//! `rpc` subcommand

use std::fmt;
use std::time::Duration;

use abscissa_core::Runnable;
use age::secrecy::zeroize::Zeroizing;
use base64ct::{Base64, Encoding};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{AUTHORIZATION, HeaderValue};
use secrecy::{ExposeSecret, SecretString};

use crate::{
    cli::RpcCliCmd, commands::AsyncRunnable, components::json_rpc::server::cookie, error::Error,
    fl, prelude::*,
};

const DEFAULT_HTTP_CLIENT_TIMEOUT: u64 = 900;

macro_rules! wfl {
    ($f:ident, $message_id:literal) => {
        write!($f, "{}", $crate::fl!($message_id))
    };

    ($f:ident, $message_id:literal, $($args:expr),* $(,)?) => {
        write!($f, "{}", $crate::fl!($message_id, $($args), *))
    };
}

#[allow(unused_macros)]
macro_rules! wlnfl {
    ($f:ident, $message_id:literal) => {
        writeln!($f, "{}", $crate::fl!($message_id))
    };

    ($f:ident, $message_id:literal, $($args:expr),* $(,)?) => {
        writeln!($f, "{}", $crate::fl!($message_id, $($args), *))
    };
}

impl AsyncRunnable for RpcCliCmd {
    async fn run(&self) -> Result<(), Error> {
        let config = APP.config();

        // `help` is generated from static method metadata, so answer it locally
        // instead of requiring a wallet with a running JSON-RPC server.
        #[cfg(zallet_build = "wallet")]
        if self.command == "help" {
            let command = match self.params.as_slice() {
                [] => None,
                [command] => Some(
                    serde_json::from_str::<String>(command).unwrap_or_else(|_| command.clone()),
                ),
                [_, _, ..] => {
                    return Err(RpcCliError::InvalidParameter.into());
                }
            };
            print!(
                "{}",
                crate::components::json_rpc::methods::help::text(
                    config.consensus.network,
                    command.as_deref(),
                )
            );
            return Ok(());
        }

        let timeout = Duration::from_secs(match self.timeout {
            Some(0) => u64::MAX,
            Some(timeout) => timeout,
            None => DEFAULT_HTTP_CLIENT_TIMEOUT,
        });

        if config.rpc.bind.is_empty() {
            return Err(RpcCliError::WalletHasNoRpcServer.into());
        }
        #[cfg(not(unix))]
        return Err(crate::error::ErrorKind::Init
            .context("Authenticated local wallet RPC requires a supported Unix socket")
            .into());
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let dir = config.datadir();
            zallet_paths::check_directory(dir, true, false)
                .map_err(|_| RpcCliError::FailedToConnect)?;
            let path = dir.join("wallet-rpc.sock");
            let meta =
                std::fs::symlink_metadata(&path).map_err(|_| RpcCliError::FailedToConnect)?;
            if !meta.file_type().is_socket()
                || meta.uid() != zallet_paths::owner_uid()
                || meta.mode() & 0o077 != 0
            {
                return Err(RpcCliError::FailedToConnect.into());
            }
            let stream = tokio::net::UnixStream::connect(&path)
                .await
                .map_err(|_| RpcCliError::FailedToConnect)?;
            if stream.peer_cred().map(|c| c.uid()).ok() != Some(zallet_paths::owner_uid()) {
                return Err(RpcCliError::FailedToConnect.into());
            }
            // The verified connection itself carries the request. Reconnection never replays a call.
            let (mut client, connection) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                    .await
                    .map_err(|_| RpcCliError::FailedToConnect)?;
            tokio::spawn(connection);
            let credentials = config
                .rpc
                .auth
                .iter()
                .find_map(|auth| {
                    auth.password.as_ref().map(|pw| {
                        SecretString::new(format!("{}:{}", auth.user, pw.expose_secret()))
                    })
                })
                .map(Ok)
                .unwrap_or_else(|| cookie::read_cookie(dir).map(SecretString::new))?;
            let mut auth = HeaderValue::from_str(&format!(
                "Basic {}",
                Base64::encode_string(credentials.expose_secret().as_bytes())
            ))
            .map_err(|_| RpcCliError::FailedToConnect)?;
            auth.set_sensitive(true);
            let mut params = Vec::new();
            for param in &self.params {
                params.push(match param.strip_prefix('@') {
                    Some(source) => serde_json::Value::String(read_indirect_param(source)?),
                    None => {
                        serde_json::from_str(param).map_err(|_| RpcCliError::InvalidParameter)?
                    }
                });
            }
            let body =
                serde_json::json!({"jsonrpc":"2.0","id":1,"method":self.command,"params":params});
            let req = hyper::Request::post("/")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .header(AUTHORIZATION, auth)
                .body(Full::new(Bytes::from(body.to_string())))
                .map_err(|_| RpcCliError::FailedToConnect)?;
            let call = async {
                let reply = client
                    .send_request(req)
                    .await
                    .map_err(|_| RpcCliError::FailedToConnect)?;
                if !reply.status().is_success() {
                    return Err(RpcCliError::RequestFailed(reply.status().to_string()));
                }
                let raw = Limited::new(reply.into_body(), 10 * 1024 * 1024)
                    .collect()
                    .await
                    .map_err(|_| RpcCliError::RequestFailed("Incomplete wallet response".into()))?
                    .to_bytes();
                let msg: serde_json::Value =
                    serde_json::from_slice(&raw).map_err(|_| RpcCliError::FailedToConnect)?;
                if msg["id"] != 1 || msg["jsonrpc"] != "2.0" {
                    return Err(RpcCliError::FailedToConnect);
                }
                if let Some(error) = msg.get("error") {
                    return Err(RpcCliError::RequestFailed(
                        error
                            .get("code")
                            .and_then(|v| v.as_i64())
                            .map(|c| format!("Wallet RPC error {c}"))
                            .unwrap_or_else(|| "Invalid wallet RPC error".into()),
                    ));
                }
                msg.get("result")
                    .cloned()
                    .ok_or(RpcCliError::FailedToConnect)
            };
            let response = if self.timeout == Some(0) {
                call.await?
            } else {
                tokio::time::timeout(timeout, call)
                    .await
                    .map_err(|_| RpcCliError::RequestFailed("Wallet RPC timed out".into()))??
            };
            // Print the response.
            match response {
                serde_json::Value::String(s) => print!("{s}"),
                _ => serde_json::to_writer_pretty(std::io::stdout(), &response)
                    .expect("response should be valid"),
            }

            Ok(())
        }
    }
}

/// Reads the value of an `@PATH` parameter: the first line of `PATH`, without its line
/// terminator.
///
/// `-` means standard input, prompting without echo when it is a terminal. This exists so
/// that secret parameters (a `z_importkey` spending key, a `walletpassphrase` passphrase)
/// never have to appear in the process argument vector, where other local users can read
/// them from process listings and where the shell records them in its history.
fn read_indirect_param(source: &str) -> Result<String, RpcCliError> {
    use std::io::{BufRead, IsTerminal};

    let read_failed = |_: std::io::Error| RpcCliError::ParamReadFailed;

    if source == "-" && std::io::stdin().is_terminal() {
        return rpassword::prompt_password(fl!("rpc-cli-param-prompt")).map_err(read_failed);
    }

    // The buffer holds the parameter in the clear, so zeroize it on drop.
    let mut buf = Zeroizing::new(Vec::new());
    if source == "-" {
        std::io::stdin()
            .lock()
            .read_until(b'\n', &mut buf)
            .map_err(read_failed)?;
    } else {
        let file = std::fs::File::open(source).map_err(read_failed)?;
        std::io::BufReader::new(file)
            .read_until(b'\n', &mut buf)
            .map_err(read_failed)?;
    }

    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }

    std::str::from_utf8(&buf)
        .map(|s| s.to_owned())
        .map_err(|_| RpcCliError::ParamReadFailed)
}

impl Runnable for RpcCliCmd {
    fn run(&self) {
        self.run_on_runtime();
    }
}

/// Errors that can occur while running the `zallet rpc` client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcCliError {
    /// The wallet's JSON-RPC server could not be reached.
    FailedToConnect,
    /// A request parameter was not valid JSON.
    InvalidParameter,
    /// An `@PATH` request parameter could not be read.
    ParamReadFailed,
    /// The JSON-RPC request failed.
    RequestFailed(String),
    /// The wallet is not running a JSON-RPC server.
    WalletHasNoRpcServer,
}

impl fmt::Display for RpcCliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FailedToConnect => wfl!(f, "err-rpc-cli-conn-failed"),
            Self::InvalidParameter => write!(f, "Invalid JSON parameter"),
            Self::ParamReadFailed => write!(f, "Could not read indirect RPC parameter"),
            Self::RequestFailed(e) => {
                wfl!(f, "err-rpc-cli-request-failed", error = e)
            }
            Self::WalletHasNoRpcServer => wfl!(f, "err-rpc-cli-no-server"),
        }
    }
}

impl std::error::Error for RpcCliError {}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::read_indirect_param;

    /// Writes `contents` to a temporary file and returns its path.
    fn temp_file(contents: &[u8]) -> tempfile::TempPath {
        let mut f = tempfile::NamedTempFile::new().expect("creates temp file");
        f.write_all(contents).expect("writes temp file");
        f.into_temp_path()
    }

    /// Only the first line is taken, and the line terminator is not part of the value:
    /// a here-doc or `echo` adds a trailing newline that is not part of the secret.
    #[test]
    fn reads_first_line_without_terminator() {
        for (contents, expected) in [
            (&b"secret-key"[..], "secret-key"),
            (&b"secret-key\n"[..], "secret-key"),
            (&b"secret-key\r\n"[..], "secret-key"),
            (&b"secret-key\nnot this\n"[..], "secret-key"),
            (&b""[..], ""),
        ] {
            let path = temp_file(contents);
            assert_eq!(
                read_indirect_param(path.to_str().expect("valid path")).expect("reads param"),
                expected,
                "contents {contents:?}",
            );
        }
    }

    #[test]
    fn missing_file_is_an_error() {
        assert!(read_indirect_param("/nonexistent/zallet-rpc-param").is_err());
    }
}
