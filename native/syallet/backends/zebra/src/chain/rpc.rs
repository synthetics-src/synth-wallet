//! A small direct JSON-RPC client for zebrad, used by the zebra backend for mempool
//! access, transaction submission, and the node's network-upgrade table.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use jsonrpsee::core::{client::ClientT, params::ArrayParams};
use jsonrpsee_http_client::{HeaderMap, HeaderValue, HttpClient, HttpClientBuilder};
use serde::Deserialize;

use zallet_core::components::chain::{ChainError, UpgradeStatus};
use zallet_core::error::{Error, ErrorKind};

/// The subset of `getblockchaininfo` we consume: the network-upgrade table, keyed by
/// consensus branch ID (as an eight-digit hex string).
#[derive(Deserialize)]
pub(crate) struct BlockchainInfo {
    pub(crate) upgrades: HashMap<String, NetworkUpgradeInfo>,
    /// Present only for the private candidate, in canonical lowercase hex.
    pub(crate) synthprofiledigest: Option<String>,
}

/// A single entry of the `getblockchaininfo` `upgrades` table.
#[derive(Deserialize)]
pub(crate) struct NetworkUpgradeInfo {
    /// The node’s name for the upgrade, used for diagnostics only.
    pub(crate) name: String,
    /// The activation height the node reports for the upgrade.
    #[serde(rename = "activationheight")]
    pub(crate) activation_height: u32,
    /// Whether the node treats the upgrade as active, pending, or disabled. Deserialized
    /// straight into the backend-neutral [`UpgradeStatus`].
    pub(crate) status: UpgradeStatus,
}

enum Auth {
    /// Static Basic auth credentials (pre-encoded, never change).
    Basic(String),
    /// Cookie file path — re-read on every request so a zebrad restart is handled transparently.
    Cookie(PathBuf),
}

/// A JSON-RPC client for the backing validator.
#[derive(Clone)]
pub(crate) struct ValidatorRpcClient {
    url: String,
    auth: std::sync::Arc<Auth>,
}

impl ValidatorRpcClient {
    /// Builds an authenticated client. Uses cookie auth when `cookie_path` is set,
    /// otherwise HTTP Basic auth with `user`/`password`.
    pub(crate) fn new(
        address: &str,
        user: &str,
        password: &str,
        cookie_path: Option<&Path>,
    ) -> Result<Self, Error> {
        // Resolve the configured endpoint to a loopback literal before handling credentials.
        let endpoint = address.parse::<std::net::SocketAddr>().ok().or_else(|| {
            let port = address.strip_prefix("localhost:")?.parse::<u16>().ok()?;
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        }).filter(|socket| socket.ip().is_loopback() && socket.port() != 0)
          .ok_or_else(|| ErrorKind::Init.context("validator RPC requires a loopback address and port"))?;
        let auth = match cookie_path {
            Some(path) => Auth::Cookie(path.to_path_buf()),
            None => Auth::Basic(STANDARD.encode(format!("{user}:{password}"))),
        };

        Ok(Self {
            url: format!("http://{endpoint}"),
            auth: std::sync::Arc::new(auth),
        })
    }

    /// Builds a fresh `HttpClient` with current credentials.
    ///
    /// For cookie auth this re-reads the cookie file, so a zebrad restart that
    /// rotates the cookie is handled transparently on the next request.
    fn build_client(&self) -> Result<HttpClient, Error> {
        let credentials = match self.auth.as_ref() {
            Auth::Basic(encoded) => encoded.clone(),
            Auth::Cookie(path) => {
                let content = std::fs::read_to_string(path)
                    .map_err(|e| ErrorKind::Generic.context(format!("reading RPC cookie: {e}")))?;
                let token = content
                    .trim()
                    .strip_prefix("__cookie__:")
                    .unwrap_or(content.trim());
                STANDARD.encode(format!("__cookie__:{token}"))
            }
        };

        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Basic {credentials}"))
                .map_err(|e| ErrorKind::Generic.context(format!("invalid RPC auth header: {e}")))?,
        );

        HttpClientBuilder::default()
            .set_headers(headers)
            .build(&self.url)
            .map_err(|e| {
                ErrorKind::Generic
                    .context(format!("building RPC client: {e}"))
                    .into()
            })
    }

    /// `sendrawtransaction(hex)` — returns the txid hex string.
    pub(crate) async fn send_raw_transaction(&self, tx_hex: String) -> Result<String, ChainError> {
        let mut params = ArrayParams::new();
        params.insert(tx_hex).map_err(|_| ChainError::NotSubmitted)?;
        let client = self.build_client().map_err(|_| ChainError::NotSubmitted)?;
        client.request("sendrawtransaction", params).await.map_err(|err| {
            use jsonrpsee::core::ClientError;
            match err {
                ClientError::Call(ref response)
                    if matches!(response.code(), -22 | -25 | -26)
                        || (response.code() == -1 && response.message() == "mempool is disabled since synchronization is behind the chain tip") =>
                    ChainError::SubmissionRefused,
                _ => ChainError::unavailable("transaction submission outcome is unknown"),
            }
        })
    }

    /// `getblockchaininfo()` — returns the network upgrades the backing node follows.
    pub(crate) async fn get_blockchain_info(&self) -> Result<BlockchainInfo, Error> {
        self.build_client()?
            .request("getblockchaininfo", ArrayParams::new())
            .await
            .map_err(|e| ErrorKind::Generic.context(e).into())
    }

    /// `getrawmempool()` — returns the mempool txid hex strings.
    pub(crate) async fn get_raw_mempool(&self) -> Result<Vec<String>, Error> {
        self.build_client()?
            .request("getrawmempool", ArrayParams::new())
            .await
            .map_err(|e| ErrorKind::Generic.context(e).into())
    }

    /// `getrawtransaction(txid, 0)` — returns the raw transaction hex string.
    pub(crate) async fn get_raw_transaction(&self, txid_hex: String) -> Result<String, Error> {
        let mut params = ArrayParams::new();
        params
            .insert(txid_hex)
            .map_err(|e| ErrorKind::Generic.context(e))?;
        params
            .insert(0u8)
            .map_err(|e| ErrorKind::Generic.context(e))?;
        self.build_client()?
            .request("getrawtransaction", params)
            .await
            .map_err(|e| ErrorKind::Generic.context(e).into())
    }
}
