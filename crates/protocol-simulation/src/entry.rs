//! 仅接受平台签发的 TLS 身份，业务路由统一校验 Agent 凭据。
use axum::{
    Router,
    extract::{Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::Response,
};
use axum_server::{Handle, tls_rustls::RustlsConfig};
use std::{env, io, net::SocketAddr, sync::Arc, time::Duration};

/// 启动 HTTPS 服务，收到退出信号后限时排空连接。
pub async fn serve(
    addr: SocketAddr,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let path = |name: &'static str| {
        env::var_os(name).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, name))
    };
    let token = std::fs::read_to_string(path("VEYDECK_ENTRY_TOKEN_FILE")?)?;
    if token.trim().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "入口令牌为空"));
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tls = RustlsConfig::from_pem_file(
        path("VEYDECK_ENTRY_TLS_CERT_FILE")?,
        path("VEYDECK_ENTRY_TLS_KEY_FILE")?,
    )
    .await?;
    let token: Arc<str> = token.trim().into();
    let app = app.layer(middleware::from_fn_with_state(token, authenticate));
    let handle = Handle::new();
    let drain = handle.clone();
    tokio::spawn(async move {
        shutdown.await;
        drain.graceful_shutdown(Some(Duration::from_secs(8)));
    });
    axum_server::bind_rustls(addr, tls)
        .handle(handle)
        .serve(app.into_make_service())
        .await
}

/// 就绪探测和独立鉴权的引擎回调免入口令牌，业务层不接收平台凭据。
async fn authenticate(
    State(expected): State<Arc<str>>,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let token = request.headers_mut().remove("x-veydeck-entry-token");
    let exempt = request.method() == Method::GET && request.uri().path() == "/health"
        // 引擎回调由 record_event 单独校验实例凭据。
        || request.method() == Method::POST && request.uri().path() == "/internal/events";
    if !exempt
        && !token
            .is_some_and(|v| constant_time_eq::constant_time_eq(v.as_bytes(), expected.as_bytes()))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(request).await)
}
