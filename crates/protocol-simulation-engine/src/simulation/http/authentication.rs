//! HTTP Basic、表单与有限 Cookie 会话；认证材料仅进入结构化审计。

use super::{DEFAULT_HTML, HttpConnection, SimulationContext};
use crate::simulation::common::{SimLogDraft, encode_hex, report_authentication};
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use protocol_simulation_common::{
    AuthenticationAudit, AuthenticationMaterial, AuthenticationOutcome, AuthenticationPolicy,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const MAX_FORM_BYTES: usize = 16 * 1024;
const MAX_SESSIONS: usize = 256;
const SESSION_TTL: Duration = Duration::from_secs(300);
const COOKIE_NAME: &str = "service_session";

/// 仅保存随机会话令牌的有效期，不保存请求密码。
pub(super) struct Session {
    expires: Instant,
}

/// 表单字段必须明确命名，重复字段由解码器拒绝。
#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

/// 固定合成页面，不回显身份、Cookie 或请求内容。
const DASHBOARD: &str = r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Service Administration</title></head><body><main data-page="service-dashboard"><h1>Service Administration</h1><p>Service status: healthy</p><dl><dt>Host</dt><dd>app-server</dd><dt>Environment</dt><dd>Internal services</dd></dl><form method="post" action="/logout"><button type="submit">Sign out</button></form></main></body></html>"#;

/// 构建禁止缓存的认证响应。
fn response(status: StatusCode, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(status)
        .header("Content-Type", "text/html; charset=utf-8")
        .header("Cache-Control", "no-store")
        .body(body.into())
        .expect("static HTTP response headers are valid")
}

/// 未认证访问使用标准 Basic 挑战。
fn challenge() -> Response {
    let mut response = response(StatusCode::UNAUTHORIZED, "Authentication required");
    response.headers_mut().insert(
        "WWW-Authenticate",
        "Basic realm=\"Service\", charset=\"UTF-8\""
            .parse()
            .expect("static Basic challenge is valid"),
    );
    response
}

/// 严格解码 Basic 凭据，不把 Base64 当作加密或认证结果。
fn basic(header: &str) -> Result<(String, Vec<u8>), &'static str> {
    if header.len() > 8192 {
        return Err("Authorization header exceeds size limit");
    }
    let (scheme, value) = header
        .split_once(' ')
        .ok_or("Invalid Authorization header")?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return Err("Unsupported authentication scheme");
    }
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| "Invalid Basic encoding")?;
    let colon = bytes
        .iter()
        .position(|byte| *byte == b':')
        .ok_or("Invalid Basic credentials")?;
    let username = std::str::from_utf8(&bytes[..colon]).map_err(|_| "Invalid Basic username")?;
    let password = &bytes[colon + 1..];
    if username.len() > 1024
        || password.len() > 4096
        || username.chars().any(char::is_control)
        || password.iter().any(u8::is_ascii_control)
    {
        return Err("Invalid or oversized HTTP credentials");
    }
    Ok((username.into(), password.to_vec()))
}

/// 同名 Cookie 必须唯一，避免对重复 Cookie 的解释不一致。
fn cookie(headers: &HeaderMap) -> Option<String> {
    let mut tokens = headers
        .get_all("cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|item| item.trim().split_once('='))
        .filter(|(name, _)| *name == COOKIE_NAME)
        .map(|(_, value)| value);
    let token = tokens.next()?;
    if tokens.next().is_some()
        || token.len() != 43
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return None;
    }
    Some(token.into())
}

/// 保存真实认证结果和原始密码字节，摘要不包含凭据。
fn authenticate(
    ctx: &SimulationContext,
    peer: SocketAddr,
    connection: &HttpConnection,
    username: &str,
    password: &[u8],
    mechanism: &str,
) -> bool {
    let accepted = AuthenticationPolicy::MatchCredentials.accepts(
        ctx.config.credentials.as_deref().unwrap_or_default(),
        Some(username),
        Some(password),
    );
    report_authentication(
        ctx.callback_url.clone(),
        SimLogDraft {
            rule_id: ctx.rule_id.clone(),
            node_id: ctx.node_id.clone(),
            client_ip: peer.ip().to_string(),
            client_port: peer.port(),
            server_port: ctx.port,
            event_type: "auth_attempt".into(),
            detail_summary: format!(
                "HTTP {mechanism} authentication {}",
                if accepted { "accepted" } else { "rejected" }
            ),
            payload_hex: None,
        },
        AuthenticationAudit {
            session_id: connection.session_id.clone(),
            attempt_id: uuid::Uuid::now_v7().to_string(),
            mechanism: mechanism.into(),
            identity: Some(username.into()),
            outcome: if accepted {
                AuthenticationOutcome::Accepted
            } else {
                AuthenticationOutcome::Rejected
            },
            material: Some(AuthenticationMaterial::Password {
                password_hex: encode_hex(password),
            }),
        },
    );
    accepted
}

/// 认证入口位于漏洞路径匹配之后，不能覆盖显式 CVE 响应。
pub(super) async fn handle(
    ctx: &SimulationContext,
    peer: SocketAddr,
    connection: &HttpConnection,
    request: &mut Request,
) -> Option<Response> {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let token = cookie(request.headers());
    if path == "/logout" {
        if method != "POST" {
            let mut reply = response(StatusCode::METHOD_NOT_ALLOWED, "POST required");
            reply
                .headers_mut()
                .insert("Allow", "POST".parse().expect("static method is valid"));
            return Some(reply);
        }
        if let Some(token) = token {
            ctx.sessions.lock().await.remove(&token);
        }
        let mut reply = response(StatusCode::SEE_OTHER, Body::empty());
        reply
            .headers_mut()
            .insert("Location", "/".parse().expect("static location is valid"));
        let clear = format!(
            "{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
            if connection.encrypted { "; Secure" } else { "" }
        );
        reply.headers_mut().insert(
            "Set-Cookie",
            clear.parse().expect("static cookie fields are valid"),
        );
        return Some(reply);
    }
    if path == "/login" && method == "POST" {
        let is_form = request
            .headers()
            .get("Content-Type")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| {
                value
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
        if !is_form {
            return Some(response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Form content type required",
            ));
        }
        let body = std::mem::replace(request.body_mut(), Body::empty());
        let data = match tokio::time::timeout(
            Duration::from_secs(5),
            to_bytes(body, MAX_FORM_BYTES),
        )
        .await
        {
            Ok(Ok(data)) => data,
            Ok(Err(_)) => {
                return Some(response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Request body exceeds limits",
                ));
            }
            Err(_) => {
                return Some(response(
                    StatusCode::REQUEST_TIMEOUT,
                    "Request body timed out",
                ));
            }
        };
        let form = match serde_urlencoded::from_bytes::<LoginForm>(&data) {
            Ok(form)
                if form.username.len() <= 1024
                    && form.password.len() <= 4096
                    && !form.username.chars().any(char::is_control)
                    && !form.password.chars().any(char::is_control) =>
            {
                form
            }
            _ => {
                return Some(response(
                    StatusCode::BAD_REQUEST,
                    "Invalid form credentials",
                ));
            }
        };
        if !authenticate(
            ctx,
            peer,
            connection,
            &form.username,
            form.password.as_bytes(),
            "http_form",
        ) {
            return Some(response(
                StatusCode::OK,
                DEFAULT_HTML.replacen(
                    "<form",
                    "<p role=\"alert\">Authentication failed</p><form",
                    1,
                ),
            ));
        }
        let now = Instant::now();
        let mut sessions = ctx.sessions.lock().await;
        sessions.retain(|_, session| session.expires > now);
        if sessions.len() >= MAX_SESSIONS {
            return Some(response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Session capacity reached",
            ));
        }
        let token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        sessions.insert(
            token.clone(),
            Session {
                expires: now + SESSION_TTL,
            },
        );
        let mut reply = response(StatusCode::SEE_OTHER, Body::empty());
        reply.headers_mut().insert(
            "Location",
            "/admin".parse().expect("static location is valid"),
        );
        let value = format!(
            "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=300{}",
            if connection.encrypted { "; Secure" } else { "" }
        );
        reply.headers_mut().insert(
            "Set-Cookie",
            value
                .parse()
                .expect("random cookie token contains valid ASCII"),
        );
        return Some(reply);
    }
    if let Some(header) = request.headers().get("Authorization") {
        if request.headers().get_all("Authorization").iter().count() != 1 {
            return Some(response(
                StatusCode::BAD_REQUEST,
                "Ambiguous Authorization headers",
            ));
        }
        let credentials = header
            .to_str()
            .map_err(|_| "Invalid Authorization header")
            .and_then(basic);
        return Some(match credentials {
            Ok((username, password))
                if authenticate(ctx, peer, connection, &username, &password, "http_basic") =>
            {
                response(StatusCode::OK, DASHBOARD)
            }
            Ok(_) => challenge(),
            Err(message) => response(StatusCode::BAD_REQUEST, message),
        });
    }
    if path == "/admin" || path.starts_with("/admin/") {
        let now = Instant::now();
        let mut sessions = ctx.sessions.lock().await;
        sessions.retain(|_, session| session.expires > now);
        let accepted = token
            .as_ref()
            .is_some_and(|token| sessions.contains_key(token));
        return Some(if accepted {
            response(StatusCode::OK, DASHBOARD)
        } else {
            challenge()
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_simulation_common::{Credential, SimHttpConfig};
    use std::collections::HashMap;

    /// 为独立会话测试创建合成实例。
    fn context() -> SimulationContext {
        SimulationContext {
            rule_id: "test".into(),
            node_id: "local".into(),
            callback_url: "http://127.0.0.1:1/events".into(),
            port: 80,
            headers: SimHttpConfig::default().response_headers().unwrap(),
            config: SimHttpConfig {
                credentials: Some(vec![Credential {
                    username: "admin".into(),
                    password: "secret".into(),
                }]),
                ..Default::default()
            },
            sessions: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Basic 使用首个冒号分隔身份，密码中的冒号必须保留。
    #[test]
    fn basic_preserves_password_bytes_and_rejects_malformed_headers() {
        let header = format!("Basic {}", STANDARD.encode(b"admin:a:b+"));
        assert_eq!(basic(&header).unwrap(), ("admin".into(), b"a:b+".to_vec()));
        for value in ["Basic ???", "Basic YWRtaW4=", "Bearer token", "Basic YToK"] {
            assert!(basic(value).is_err());
        }
    }

    /// 重复 Cookie 不能选择性匹配其中一个有效会话。
    #[test]
    fn duplicate_session_cookies_are_not_accepted() {
        let token = "A".repeat(43);
        let mut headers = HeaderMap::new();
        headers.insert("cookie", format!("{COOKIE_NAME}={token}").parse().unwrap());
        assert_eq!(cookie(&headers), Some(token.clone()));
        headers.append("cookie", format!("{COOKIE_NAME}={token}").parse().unwrap());
        assert!(cookie(&headers).is_none());
    }

    /// 过期会话在访问时清除，不依赖后台计时任务。
    #[tokio::test]
    async fn expired_sessions_cannot_access_the_dashboard() {
        let context = context();
        let token = "A".repeat(43);
        context.sessions.lock().await.insert(
            token.clone(),
            Session {
                expires: Instant::now() - Duration::from_secs(1),
            },
        );
        let mut request = Request::builder()
            .uri("/admin")
            .header("Cookie", format!("{COOKIE_NAME}={token}"))
            .body(Body::empty())
            .unwrap();
        let connection = HttpConnection {
            session_id: "test".into(),
            encrypted: false,
        };
        let result = handle(
            &context,
            "127.0.0.1:1234".parse().unwrap(),
            &connection,
            &mut request,
        )
        .await
        .unwrap();
        assert_eq!(result.status(), StatusCode::UNAUTHORIZED);
        assert!(context.sessions.lock().await.is_empty());
    }

    /// 达到会话容量时明确拒绝创建，并在过期后允许恢复。
    #[tokio::test]
    async fn session_capacity_is_bounded_and_expired_entries_are_reclaimed() {
        let context = context();
        for number in 0..MAX_SESSIONS {
            context.sessions.lock().await.insert(
                format!("{number:043}"),
                Session {
                    expires: Instant::now() + SESSION_TTL,
                },
            );
        }
        let connection = HttpConnection {
            session_id: "test".into(),
            encrypted: true,
        };
        let peer = "127.0.0.1:1234".parse().unwrap();
        let login = || {
            Request::builder()
                .method("POST")
                .uri("/login")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(Body::from("username=admin&password=secret"))
                .unwrap()
        };
        let rejected = handle(&context, peer, &connection, &mut login())
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(context.sessions.lock().await.len(), MAX_SESSIONS);
        context
            .sessions
            .lock()
            .await
            .values_mut()
            .next()
            .unwrap()
            .expires = Instant::now() - Duration::from_secs(1);
        let accepted = handle(&context, peer, &connection, &mut login())
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::SEE_OTHER);
        assert!(
            accepted.headers()["Set-Cookie"]
                .to_str()
                .unwrap()
                .contains("; Secure")
        );
        assert_eq!(context.sessions.lock().await.len(), MAX_SESSIONS);
    }
}
