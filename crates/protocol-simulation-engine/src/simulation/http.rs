//! HTTP 协议仿真运行器。

mod authentication;

use super::common::{SimLogDraft, report_sim_log_async};
use super::config::SimHttpConfig;
use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{HeaderName, HeaderValue, StatusCode},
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
        for exp in exploit_paths {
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

                // 注入自定义 Header
                if let Some(headers) = &exp.response_headers {
                    for (k, v) in headers {
                        if let (Ok(name), Ok(val)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(v),
                        ) {
                            response.headers_mut().insert(name, val);
                        }
                    }
                }

                // 强制覆写 Server Banner 标头
                {
                    let server = ctx
                        .config
                        .server_header
                        .as_deref()
                        .unwrap_or("nginx/1.24.0");
                    let parsed = HeaderValue::from_str(server);
                    if let Ok(val) = parsed {
                        response
                            .headers_mut()
                            .insert(axum::http::header::SERVER, val);
                    }
                }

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
        if let Some(headers) = &ctx.config.headers {
            for (key, value) in headers {
                if let (Ok(key), Ok(value)) = (
                    HeaderName::from_bytes(key.as_bytes()),
                    HeaderValue::from_str(value),
                ) && !response.headers().contains_key(&key)
                {
                    response.headers_mut().insert(key, value);
                }
            }
        }
        if let Ok(value) = HeaderValue::from_str(
            ctx.config
                .server_header
                .as_deref()
                .unwrap_or("nginx/1.24.0"),
        ) {
            response
                .headers_mut()
                .insert(axum::http::header::SERVER, value);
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

    // 注入自定义 Header
    if let Some(headers) = &ctx.config.headers {
        for (k, v) in headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                response.headers_mut().insert(name, val);
            }
        }
    }

    // 强制覆写 Server Banner 标头
    {
        let server = ctx
            .config
            .server_header
            .as_deref()
            .unwrap_or("nginx/1.24.0");
        let parsed = HeaderValue::from_str(server);
        if let Ok(val) = parsed {
            response
                .headers_mut()
                .insert(axum::http::header::SERVER, val);
        }
    }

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
