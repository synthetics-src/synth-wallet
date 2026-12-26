//! JSON-RPC server that is compatible with `zcashd`.

use jsonrpsee::{
    server::{RpcServiceBuilder, Server},
    tracing::info,
};
use std::path::PathBuf;
use tokio::task::JoinHandle;

use crate::{
    components::{chain::Chain, database::Database, sync::SyncStatusReader},
    config::RpcSection,
    error::{Error, ErrorKind},
    fl,
};

use super::methods::{RpcImpl, RpcServer as _};

#[cfg(zallet_build = "wallet")]
use {
    super::methods::{WalletRpcImpl, WalletRpcServer},
    crate::components::{keystore::KeyStore, sync::WalletDecryptorHandle},
};

mod error;
pub(crate) use error::LegacyCode;

pub(crate) mod authorization;
pub(crate) mod cookie;
mod http_request_compatibility;
mod method_logger;
mod rpc_call_compatibility;

type ServerTask = JoinHandle<Result<(), Error>>;

pub(crate) async fn spawn<C: Chain>(
    config: RpcSection,
    datadir: PathBuf,
    wallet: Database,
    #[cfg(zallet_build = "wallet")] keystore: KeyStore,
    chain: C,
    #[cfg(zallet_build = "wallet")] decryptor: WalletDecryptorHandle,
    sync_status: SyncStatusReader,
) -> Result<ServerTask, Error> {
    // Caller should make sure `bind` only contains a single address (for now).
    assert_eq!(config.bind.len(), 1);
    let listen_addr = config.bind[0];

    // Warm the proving caches in the background, so the first `pczt_prove` or
    // `pczt_extract` call does not pay the multi-second key-generation cost
    // inside an RPC timeout.
    super::methods::spawn_proving_cache_warmer(chain.clone());

    // Initialize the RPC methods.
    #[cfg(zallet_build = "wallet")]
    let wallet_rpc_impl = WalletRpcImpl::new(
        wallet.clone(),
        keystore.clone(),
        chain.clone(),
        decryptor,
        sync_status.clone(),
        config.async_operation_limit(),
    );
    let rpc_impl = RpcImpl::new(
        wallet,
        #[cfg(zallet_build = "wallet")]
        keystore,
        chain,
        sync_status,
    );

    let timeout = config.timeout();

    // The cookie username is reserved. Reject the config before writing a cookie file we
    // would only have to tear down again.
    if config.auth.iter().any(|a| a.user == cookie::COOKIE_USER) {
        return Err(ErrorKind::Init
            .context(fl!(
                "err-init-rpc-auth-cookie-user-reserved",
                user = cookie::COOKIE_USER
            ))
            .into());
    }

    let (cookie_user, cookie_hash, _cookie_guard) = cookie::generate_cookie(&datadir)?;
    let cookie = Some((cookie_user, cookie_hash));

    let http_middleware = tower::ServiceBuilder::new()
        .layer(
            authorization::AuthorizationLayer::new(config.auth, cookie)
                .map_err(|()| ErrorKind::Init.context(fl!("err-init-rpc-auth-invalid")))?,
        )
        .layer(http_request_compatibility::HttpRequestMiddlewareLayer::new())
        .timeout(timeout);

    // Note: `RpcServiceBuilder::rpc_logger` must not be used here; it logs full
    // call parameters and responses, which can contain secrets.
    let rpc_middleware = RpcServiceBuilder::new()
        .layer_fn(method_logger::MethodLoggerMiddleware::new)
        .layer_fn(rpc_call_compatibility::FixRpcResponseMiddleware::new);

    #[cfg(unix)]
    let local = local_socket(&datadir).map_err(|e| ErrorKind::Init.context(e))?;
    #[cfg(unix)]
    let local_service = Server::builder()
        .http_only()
        .max_request_body_size(
            http_request_compatibility::HttpRequestMiddleware::<()>::MAX_REQUEST_BODY_SIZE,
        )
        .set_http_middleware(http_middleware.clone())
        .set_rpc_middleware(rpc_middleware.clone())
        .to_service_builder();
    let server_instance = Server::builder()
        .http_only()
        // Keep the server's parse limit equal to what the compatibility middleware
        // will buffer, so neither can drift into accepting a body the other rejects.
        .max_request_body_size(
            http_request_compatibility::HttpRequestMiddleware::<()>::MAX_REQUEST_BODY_SIZE,
        )
        .set_http_middleware(http_middleware)
        .set_rpc_middleware(rpc_middleware)
        .build(listen_addr)
        .await
        .map_err(|e| ErrorKind::Init.context(e))?;
    let addr = server_instance
        .local_addr()
        .map_err(|e| ErrorKind::Init.context(e))?;
    info!("Opened RPC endpoint at {}", addr);

    #[allow(unused_mut)]
    let mut rpc_module = rpc_impl.into_rpc();
    #[cfg(zallet_build = "wallet")]
    rpc_module
        .merge(wallet_rpc_impl.into_rpc())
        .map_err(|e| ErrorKind::Init.context(e))?;

    let server_task = crate::spawn!("JSON-RPC server", async move {
        // Hold the cookie guard until the server stops (or the task is cancelled).
        // When dropped, it deletes the cookie file.
        let _cookie_guard = _cookie_guard;
        #[cfg(unix)]
        {
            let (listener, _path_guard) = local;
            let methods: jsonrpsee::server::Methods = rpc_module.clone().into();
            let (stop, _lifetime) = jsonrpsee::server::stop_channel();
            let tcp = server_instance.start(rpc_module);
            let stopped = tcp.clone().stopped();
            tokio::pin!(stopped);
            let mut clients = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    _ = clients.join_next(), if !clients.is_empty() => (),
                    socket = listener.accept(), if clients.len() < 100 => {
                        let (stream, _) = socket.map_err(|e| ErrorKind::Init.context(e))?;
                        if stream.peer_cred().map(|cred| cred.uid()).ok() != Some(zallet_paths::owner_uid()) {
                            continue;
                        }
                        let service = local_service.clone().build(methods.clone(), stop.clone());
                        let service = tower::ServiceBuilder::new()
                            .map_request(|req: hyper::Request<hyper::body::Incoming>| req.map(jsonrpsee::server::HttpBody::new))
                            .service(service);
                        clients.spawn(jsonrpsee::server::serve(stream, service));
                    }
                }
            }
        }
        #[cfg(not(unix))]
        server_instance.start(rpc_module).stopped().await;
        Ok(())
    });

    Ok(server_task)
}

#[cfg(unix)]
struct SocketPath(PathBuf);

#[cfg(unix)]
impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
fn local_socket(dir: &std::path::Path) -> std::io::Result<(tokio::net::UnixListener, SocketPath)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    zallet_paths::check_directory(dir, true, false)?;
    let path = dir.join("wallet-rpc.sock");
    // Only the holder of the data-directory lock may replace its own stale socket.
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_socket() && m.uid() == zallet_paths::owner_uid() => {
            std::fs::remove_file(&path)?
        }
        Ok(_) => return Err(std::io::Error::other("unexpected wallet socket entry")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let listener = tokio::net::UnixListener::bind(&path)?;
    let guard = SocketPath(path);
    std::fs::set_permissions(&guard.0, std::fs::Permissions::from_mode(0o600))?;
    Ok((listener, guard))
}
