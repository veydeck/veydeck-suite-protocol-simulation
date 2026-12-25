//! HTTP 协议仿真运行器。

mod authentication;

use super::common::{SimLogDraft, report_sim_log_async};
use super::config::SimHttpConfig;
use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::any,
};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tracing::info;

/// 全局共享的 HTTP 仿真参数，由 Axum 路由 Handler 消费。
struct SimulationContext {
    rule_id: String,
    node_id: String,
    callback_url: String,
    port: u16,
    config: SimHttpConfig,
    headers: protocol_simulation_common::HttpResponseHeaders,
    sessions: tokio::sync::Mutex<std::collections::HashMap<String, authentication::Session>>,
}

/// 连接级关联标识与实际 TLS 状态。
#[derive(Clone)]
struct HttpConnection {
    session_id: String,
    encrypted: bool,
}

/// 默认基础登录页，提交由真实服务端认证处理。
const DEFAULT_HTML: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Service Administration</title>
<style>body{margin:0;background:#f3f4f6;color:#1f2937;font:14px system-ui,sans-serif;display:grid;min-height:100vh;place-items:center}main{width:min(320px,85vw);padding:28px;background:white;border:1px solid #d1d5db;border-radius:6px}h1{font-size:20px;margin-top:0}label{display:block;margin-top:16px}input{box-sizing:border-box;width:100%;padding:9px;margin-top:6px;border:1px solid #9ca3af;border-radius:4px}button{width:100%;margin-top:20px;padding:10px;background:#334155;color:white;border:0;border-radius:4px}small{display:block;margin-top:20px;color:#64748b}</style></head>
<body><main data-page="service-login"><h1>Service Administration</h1><p>Sign in to manage internal services.</p>
<form action="/login" method="post"><label for="username">Username</label><input id="username" name="username" autocomplete="username" required maxlength="1024">
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="4096">
<button type="submit">Sign in</button></form><small>Internal services management</small></main></body></html>"#;

/// 核心路由拦截 Handler。
async fn simulation_handler(
    State(ctx): State<Arc<SimulationContext>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(connection): axum::Extension<HttpConnection>,
    mut req: Request,
) -> impl IntoResponse {
    let method = req.method().as_str().to_uppercase();
    let path = req.uri().path().to_string();
    let client_ip = addr.ip().to_string();
    let client_port = addr.port();

    // 1. 尝试匹配配置的漏洞路径规则
    if let Some(exploit_paths) = &ctx.config.exploit_paths {
        for (exp, headers) in exploit_paths.iter().zip(&ctx.headers.routes) {
            let path_matches = exp.path == path;
            let method_matches = exp
                .trigger_method
                .as_ref()
                .map(|m| m.to_uppercase() == method)
                .unwrap_or(true); // 若没有配置 method，则匹配所有请求

            if path_matches && method_matches {
                info!(
                    "Simulation hit exploit path: [{} {}] from {}:{} (Node: {})",
                    method, path, client_ip, client_port, ctx.node_id
                );

                // 1. 上报攻击审计日志
                let summary = format!(
                    "Exploit attempt triggered: {} {} - Returned custom status {}",
                    method, path, exp.response_status
                );
                let draft = SimLogDraft {
                    rule_id: ctx.rule_id.clone(),
                    node_id: ctx.node_id.clone(),
                    client_ip: client_ip.clone(),
                    client_port,
                    server_port: ctx.port,
                    event_type: "exploit_attempt".to_string(),
                    detail_summary: summary,
                    payload_hex: None,
                };
                report_sim_log_async(ctx.callback_url.clone(), draft);

                // 2. 组装漏洞响应
                let status = StatusCode::from_u16(exp.response_status)
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                let mut response = Response::builder()
                    .status(status)
                    .body(Body::from(exp.response_body.clone()))
                    .unwrap();

                response.headers_mut().extend(ctx.headers.global.clone());
                response.headers_mut().extend(headers.clone());
                return response;
            }
        }
    }

    // 2. 无漏洞路径匹配，返回普通 HTTP 仿真服务响应
    let summary = format!(
        "Normal HTTP access: {} {}",
        method,
        path.chars().take(256).collect::<String>()
    );
    let draft = SimLogDraft {
        rule_id: ctx.rule_id.clone(),
        node_id: ctx.node_id.clone(),
        client_ip: client_ip.clone(),
        client_port,
        server_port: ctx.port,
        event_type: "http_request".to_string(),
        detail_summary: summary,
        payload_hex: None,
    };
    report_sim_log_async(ctx.callback_url.clone(), draft);

    if let Some(mut response) = authentication::handle(&ctx, addr, &connection, &mut req).await {
        // 认证流程自身设置的挑战、缓存和会话字段优先。
        for (name, value) in &ctx.headers.global {
            response
                .headers_mut()
                .entry(name.clone())
                .or_insert_with(|| value.clone());
        }
        return response;
    }

    // 返回静态页面内容
    let body_content = ctx
        .config
        .html
        .clone()
        .unwrap_or_else(|| DEFAULT_HTML.to_string());
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(body_content))
        .unwrap();

    response.headers_mut().extend(ctx.headers.global.clone());
    response
}

/// 开启 HTTP 服务仿真。
#[allow(clippy::too_many_arguments)]
pub async fn start_http_simulation(
    rule_id: String,
    rule_name: Option<String>,
    port: u16,
    callback_url: String,
    node_id: String,
    config: SimHttpConfig,
    listener: crate::simulation::transport::TcpListener,
    shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let ctx = Arc::new(SimulationContext {
        rule_id: rule_id.clone(),
        node_id,
        callback_url,
        port,
        headers: config.response_headers()?,
        config,
        sessions: tokio::sync::Mutex::new(std::collections::HashMap::new()),
    });

    // 动态组装路由
    let app = Router::new()
        .fallback(any(simulation_handler))
        .with_state(ctx);

    let name_str = rule_name.unwrap_or_else(|| "Unknown Rule".to_string());
    info!(
        "Simulation HTTP server started for rule '{}' (ID: {}) listening on port {}",
        name_str, rule_id, port
    );

    // HTTP field names are case-insensitive, but discovery signatures often expect
    // conventional title case. Configure the HTTP/1 encoder rather than adding
    // duplicate headers or rewriting serialized response bytes.
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown_rx);
    loop {
        tokio::select! {
            accepted = listener.accept(), if connections.len() < 128 => {
                let (stream, peer) = accepted?;
                let connection = HttpConnection {
                    session_id: uuid::Uuid::now_v7().to_string(), encrypted: stream.is_encrypted(),
                };
                let app = app.clone().layer(axum::Extension(ConnectInfo(peer)))
                    .layer(axum::Extension(connection));
                let mut stop = stop_rx.clone();
                connections.spawn(async move {
                    let mut builder = hyper::server::conn::http1::Builder::new();
                    builder.title_case_headers(true)
                        .timer(TokioTimer::new())
                        .header_read_timeout(super::wire::IDLE_TIMEOUT);
                    let connection = builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(app));
                    tokio::pin!(connection);
                    tokio::select! {
                        result = &mut connection => { if let Err(error) = result { tracing::debug!(%peer, %error, "HTTP connection ended"); } }
                        _ = stop.changed() => { connection.as_mut().graceful_shutdown(); let _ = connection.await; }
                    }
                });
            }
            _ = &mut shutdown_rx => break,
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    let _ = stop_tx.send(true);
    if tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.abort_all();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 路由仅覆盖同名字段，不能污染后续响应或改写内置认证响应。
    #[tokio::test]
    async fn merges_http_headers_by_response_kind() {
        let config: SimHttpConfig = serde_json::from_value(serde_json::json!({
            "server_header": "test-service",
            "headers": {"X-Shared":"global", "Content-Type":"text/plain", "CACHE-Control":"public", "WWW-Authenticate":"test"},
            "exploit_paths":[
                {"path":"/custom","response_status":201,"response_body":"{}","response_headers":{"content-TYPE":"application/json","X-Only":"route"}},
                {"path":"/inherit","response_status":200,"response_body":""}
            ]
        })).unwrap();
        // 使用回环地址和动态端口，验证实际 HTTP 编码后的字段。
        let raw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = raw.local_addr().unwrap();
        let listener = crate::simulation::transport::TcpListener::new(raw, None).unwrap();
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(start_http_simulation(
            "test".into(),
            None,
            addr.port(),
            String::new(),
            "local".into(),
            config,
            listener,
            shutdown,
        ));
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();
        let get = |path: &str| client.get(format!("http://{addr}{path}")).send();
        let custom = get("/custom").await.unwrap();
        assert_eq!(custom.status(), StatusCode::CREATED);
        assert_eq!(custom.headers()["content-type"], "application/json");
        assert_eq!(custom.headers().get_all("content-type").iter().count(), 1);
        assert_eq!(custom.headers()["x-only"], "route");
        assert_eq!(custom.headers()["x-shared"], "global");
        assert_eq!(custom.headers()["server"], "test-service");
        for path in ["/", "/inherit"] {
            let response = get(path).await.unwrap();
            assert_eq!(response.headers()["content-type"], "text/plain");
            assert_eq!(response.headers()["x-shared"], "global");
            assert!(!response.headers().contains_key("x-only"));
        }
        let auth = get("/admin").await.unwrap();
        assert_eq!(auth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(auth.headers()["cache-control"], "no-store");
        assert_eq!(auth.headers()["content-type"], "text/html; charset=utf-8");
        assert!(
            auth.headers()["www-authenticate"]
                .as_bytes()
                .starts_with(b"Basic ")
        );
        assert_eq!(auth.headers()["x-shared"], "global");
        assert_eq!(auth.headers()["server"], "test-service");
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
    }
}
