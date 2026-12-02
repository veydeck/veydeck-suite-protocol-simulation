//! MongoDB 有界 BSON 协议、SCRAM-SHA-256 和有限合成查询。

use super::common::{SimLogDraft, report_authentication, report_sim_log_async};
use super::config::SimMongodbConfig;
use super::scram::Scram;
use crate::simulation::transport::{TcpListener, TcpStream};
use anyhow::{Context as _, ensure};
use bson::{
    Binary, Bson, Document, doc,
    raw::{RawBsonRef, RawDocument},
    spec::BinarySubtype,
};
use protocol_simulation_common::{AuthenticationAudit, AuthenticationOutcome};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

const OP_REPLY: i32 = 1;
const OP_QUERY: i32 = 2004;
const OP_MSG: i32 = 2013;
const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

/// 实例服务身份与合成规则配置。
struct Context {
    rule_id: String,
    callback_url: String,
    node_id: String,
    port: u16,
    config: SimMongodbConfig,
}

/// 经过结构校验的命令及响应关联标识。
struct Request {
    request_id: i32,
    opcode: i32,
    command: String,
    document: Document,
    database: String,
}

/// 单个连接正在进行的 SASL 认证状态。
struct Conversation {
    id: i32,
    username: String,
    state: Scram,
}

/// 在递归构造 BSON 对象之前限制深度、字段数量和重复键。
fn validate_document(raw: &RawDocument, depth: usize, fields: &mut usize) -> anyhow::Result<()> {
    ensure!(depth <= 16, "MongoDB BSON nesting limit exceeded");
    let mut names = HashSet::new();
    for item in raw {
        let (key, value) = item?;
        *fields += 1;
        ensure!(
            *fields <= 4096 && names.insert(key.as_str()),
            "MongoDB BSON contains excessive or duplicate fields"
        );
        match value {
            RawBsonRef::Document(document) => validate_document(document, depth + 1, fields)?,
            RawBsonRef::Array(array) => validate_document(
                RawDocument::from_bytes(array.as_bytes())?,
                depth + 1,
                fields,
            )?,
            RawBsonRef::JavaScriptCodeWithScope(_) => {
                anyhow::bail!("MongoDB JavaScript scope is unsupported")
            }
            _ => {}
        }
    }
    Ok(())
}

/// 从报文边界内读取小端整数。
fn read_i32_le(bytes: &[u8], offset: usize) -> anyhow::Result<i32> {
    Ok(i32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .context("truncated MongoDB integer")?
            .try_into()?,
    ))
}

/// 依据报文边界解析命令，不在任意负载中搜索关键词。
fn parse_request(raw: &[u8]) -> anyhow::Result<Request> {
    ensure!(
        raw.len() >= 16 && read_i32_le(raw, 0)? as usize == raw.len(),
        "invalid MongoDB message length"
    );
    let opcode = read_i32_le(raw, 12)?;
    let document_bytes = match opcode {
        OP_MSG => {
            let flags = read_i32_le(raw, 16)? as u32;
            ensure!(
                flags & 0xffff == 0 && raw.get(20) == Some(&0),
                "unsupported MongoDB message flags or sections"
            );
            raw.get(21..).context("missing MongoDB command body")?
        }
        OP_QUERY => {
            ensure!(
                read_i32_le(raw, 16)? & !4 == 0,
                "unsupported MongoDB query flags"
            );
            let namespace = raw.get(20..).context("missing MongoDB namespace")?;
            let end = namespace
                .iter()
                .position(|byte| *byte == 0)
                .context("unterminated MongoDB namespace")?;
            ensure!(
                namespace[..end].ends_with(b".$cmd"),
                "only MongoDB command queries are supported"
            );
            raw.get(20 + end + 1 + 8..)
                .context("truncated MongoDB query")?
        }
        _ => anyhow::bail!("unsupported MongoDB opcode"),
    };
    let raw_document = RawDocument::from_bytes(document_bytes)?;
    validate_document(raw_document, 0, &mut 0)?;
    let document = Document::try_from(raw_document)?;
    let command = document
        .keys()
        .next()
        .context("empty MongoDB command")?
        .to_ascii_lowercase();
    ensure!(command.len() <= 128, "MongoDB command name is too large");
    let database = if opcode == OP_QUERY {
        let namespace = &raw[20..];
        let end = namespace
            .iter()
            .position(|byte| *byte == 0)
            .context("unterminated MongoDB namespace")?;
        std::str::from_utf8(&namespace[..end])?
            .strip_suffix(".$cmd")
            .context("invalid MongoDB command namespace")?
            .to_string()
    } else {
        document.get_str("$db").unwrap_or("admin").to_string()
    };
    ensure!(
        !database.is_empty() && database.len() <= 63 && !database.chars().any(char::is_control),
        "invalid MongoDB database name"
    );
    Ok(Request {
        request_id: read_i32_le(raw, 4)?,
        opcode,
        command,
        document,
        database,
    })
}

/// 对 MongoDB 消息与原生端口的 HTTP 误访分别处理。
enum Incoming {
    Command(Request),
    HttpDiagnostic,
}

/// 返回原生端口诊断，不返回管理页面或数据库内容。
fn http_diagnostic() -> Vec<u8> {
    let body =
        "It looks like you are trying to access MongoDB over HTTP on the native driver port.\n";
    format!("HTTP/1.0 200 OK\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",body.len()).into_bytes()
}

/// 读取有界消息；HTTP 误访只接受完整、长度受限的 GET 请求头。
async fn read_request<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
) -> anyhow::Result<Option<Incoming>> {
    let mut header = [0; 16];
    match stream.read_exact(&mut header).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if header.starts_with(b"GET ") {
        let mut request = header.to_vec();
        while !request.ends_with(b"\r\n\r\n") {
            ensure!(
                request.len() < 8192,
                "MongoDB HTTP diagnostic request exceeds size limit"
            );
            request.push(stream.read_u8().await?);
        }
        let end = request
            .windows(2)
            .position(|bytes| bytes == b"\r\n")
            .context("invalid HTTP request line")?;
        ensure!(
            request[..end].ends_with(b" HTTP/1.0") || request[..end].ends_with(b" HTTP/1.1"),
            "invalid native-port HTTP request"
        );
        return Ok(Some(Incoming::HttpDiagnostic));
    }
    let length = usize::try_from(read_i32_le(&header, 0)?)?;
    ensure!(
        (16..=MAX_MESSAGE_SIZE).contains(&length),
        "MongoDB message exceeds size limits"
    );
    let mut bytes = vec![0; length];
    bytes[..16].copy_from_slice(&header);
    stream.read_exact(&mut bytes[16..]).await?;
    Ok(Some(Incoming::Command(parse_request(&bytes)?)))
}

/// 构建与请求关联的 OP_REPLY 或 OP_MSG 响应。
fn build_response(request: &Request, document: &Document) -> anyhow::Result<Vec<u8>> {
    let mut body = Vec::new();
    let opcode = if request.opcode == OP_QUERY {
        body.extend_from_slice(&0_i32.to_le_bytes());
        body.extend_from_slice(&0_i64.to_le_bytes());
        body.extend_from_slice(&0_i32.to_le_bytes());
        body.extend_from_slice(&1_i32.to_le_bytes());
        OP_REPLY
    } else {
        body.extend_from_slice(&0_i32.to_le_bytes());
        body.push(0);
        OP_MSG
    };
    body.extend_from_slice(&document.to_vec()?);
    let mut result = ((16 + body.len()) as i32).to_le_bytes().to_vec();
    result.extend_from_slice(&1_i32.to_le_bytes());
    result.extend_from_slice(&request.request_id.to_le_bytes());
    result.extend_from_slice(&opcode.to_le_bytes());
    result.extend_from_slice(&body);
    Ok(result)
}

/// 返回协议级错误，不暴露认证材料或配置密码。
fn failure(code: i32, message: &str) -> Document {
    doc! { "ok": 0.0, "code": code, "errmsg": message }
}

/// 将认证消息封装为标准 BSON 二进制字段。
fn binary(bytes: &[u8]) -> Bson {
    Bson::Binary(Binary {
        subtype: BinarySubtype::Generic,
        bytes: bytes.to_vec(),
    })
}

/// 提取长度受限的 SASL 文本消息。
fn sasl_payload(document: &Document, limit: usize) -> anyhow::Result<&str> {
    let bytes = document
        .get_binary_generic("payload")
        .context("missing MongoDB SASL payload")?;
    ensure!(
        bytes.len() <= limit,
        "MongoDB SASL payload exceeds size limit"
    );
    std::str::from_utf8(bytes).context("invalid MongoDB SASL UTF-8")
}

/// 生成包含真实对端地址的命令或认证审计草稿。
fn draft(ctx: &Context, peer: SocketAddr, kind: &str, summary: String) -> SimLogDraft {
    SimLogDraft {
        rule_id: ctx.rule_id.clone(),
        node_id: ctx.node_id.clone(),
        client_ip: peer.ip().to_string(),
        client_port: peer.port(),
        server_port: ctx.port,
        event_type: kind.into(),
        detail_summary: summary,
        payload_hex: None,
    }
}

/// 匿名提供身份探测，业务查询由连接认证状态控制。
fn service_response(request: &Request, config: &SimMongodbConfig, authenticated: bool) -> Document {
    let version = config.server_version.as_deref().unwrap_or("7.0.14-veydeck");
    let hostname = config.hostname.as_deref().unwrap_or("mongodb-veydeck");
    match request.command.as_str() {
        "hello" | "ismaster" => doc! {
            "isWritablePrimary": true, "ismaster": true, "helloOk": true,
            "me": format!("{hostname}:27017"), "minWireVersion": 0,
            "maxWireVersion": config.max_wire_version.unwrap_or(21),
            "maxBsonObjectSize": (MAX_MESSAGE_SIZE-64) as i32,
            "maxMessageSizeBytes": MAX_MESSAGE_SIZE as i32, "maxWriteBatchSize": 1,
            "saslSupportedMechs": ["SCRAM-SHA-256"], "ok": 1.0,
        },
        "buildinfo" => {
            doc! { "version": version, "gitVersion": "veydeck-protocol-simulation", "bits": 64, "ok": 1.0 }
        }
        "ping" => doc! { "ok": 1.0 },
        _ if config.require_auth.unwrap_or(config.credentials.is_some()) && !authenticated => {
            let message = if request.command == "serverstatus" {
                format!(
                    "not authorized on {} to execute command {{ serverStatus: 1.0 }}",
                    request.database
                )
            } else {
                format!(
                    "not authorized on {} to execute command {}",
                    request.database, request.command
                )
            };
            doc! {"ok":0.0,"errmsg":message,"code":13,"codeName":"Unauthorized"}
        }
        "serverstatus" => {
            doc! { "host": hostname, "version": version, "process": "mongod", "pid": 1_i64,
            "uptime": 3600_i64, "uptimeMillis": 3600000_i64, "connections": { "current": 1, "available": 127 }, "ok": 1.0 }
        }
        "listdatabases" => doc! { "databases": [
            { "name": "admin", "sizeOnDisk": 1024_i64, "empty": false },
            { "name": "inventory", "sizeOnDisk": 1024_i64, "empty": false },
        ], "totalSize": 2048_i64, "ok": 1.0 },
        "listcollections" => {
            let database = &request.database;
            doc! { "cursor": { "id": 0_i64, "ns": format!("{database}.$cmd.listCollections"), "firstBatch": [
                { "name": "services", "type": "collection", "options": {}, "info": { "readOnly": true } }
            ] }, "ok": 1.0 }
        }
        "find" => {
            let collection = request.document.get_str("find").unwrap_or("");
            let database = &request.database;
            if request
                .document
                .get_document("filter")
                .is_ok_and(|filter| !filter.is_empty())
            {
                return failure(2, "Only an empty synthetic filter is supported");
            }
            let batch = if collection == "services" {
                vec![doc! { "_id": 1, "name": "internal-service", "status": "active" }]
            } else {
                vec![]
            };
            doc! { "cursor": { "id": 0_i64, "ns": format!("{database}.{collection}"), "firstBatch": batch }, "ok": 1.0 }
        }
        "endsessions" => doc! { "ok": 1.0 },
        _ => failure(59, "Command is not supported by protocol simulation"),
    }
}

/// 按连接隔离认证状态，完成认证后才开放合成查询。
async fn handle(ctx: Arc<Context>, mut stream: TcpStream, peer: SocketAddr) -> anyhow::Result<()> {
    let session_id = uuid::Uuid::now_v7().to_string();
    let mut conversation: Option<Conversation> = None;
    let mut authenticated = false;
    for _ in 0..128 {
        let Some(request) =
            tokio::time::timeout(super::wire::IDLE_TIMEOUT, read_request(&mut stream)).await??
        else {
            return Ok(());
        };
        let request = match request {
            Incoming::Command(request) => request,
            Incoming::HttpDiagnostic => {
                stream.write_all(&http_diagnostic()).await?;
                report_sim_log_async(
                    ctx.callback_url.clone(),
                    draft(
                        &ctx,
                        peer,
                        "mongodb_command",
                        "MongoDB native-port HTTP diagnostic".into(),
                    ),
                );
                return Ok(());
            }
        };
        let response = match request.command.as_str() {
            "saslstart" => {
                authenticated = false;
                conversation = None;
                let auth_database = ctx.config.auth_database.as_deref().unwrap_or("admin");
                if request.document.get_str("mechanism").ok() != Some("SCRAM-SHA-256")
                    || request.database != auth_database
                {
                    failure(18, "Unsupported authentication mechanism or database")
                } else {
                    let first = sasl_payload(&request.document, 1024)?;
                    let username = super::scram::username(first)?;
                    let password = ctx
                        .config
                        .credentials
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .find(|credential| credential.username == username)
                        .map(|credential| credential.password.as_str());
                    if let Some(password) = password {
                        ensure!(
                            stringprep::saslprep(password).is_ok(),
                            "MongoDB password cannot be SASL-prepared"
                        );
                    }
                    match Scram::start(first, password) {
                        Ok(state) => {
                            let id = rand::random_range(1..i32::MAX);
                            let response = doc! { "conversationId": id, "done": false, "payload": binary(state.server_first().as_bytes()), "ok": 1.0 };
                            conversation = Some(Conversation {
                                id,
                                username,
                                state,
                            });
                            response
                        }
                        Err(_) => failure(18, "Invalid SCRAM first message"),
                    }
                }
            }
            "saslcontinue" => match conversation.take() {
                Some(active)
                    if request.document.get_i32("conversationId").ok() == Some(active.id) =>
                {
                    let final_message = sasl_payload(&request.document, 2048)?;
                    match active.state.finish(final_message) {
                        Ok(result) => {
                            authenticated = result.accepted;
                            report_authentication(
                                ctx.callback_url.clone(),
                                draft(
                                    &ctx,
                                    peer,
                                    "auth_attempt",
                                    format!(
                                        "MongoDB SCRAM authentication {}",
                                        if authenticated {
                                            "accepted"
                                        } else {
                                            "rejected"
                                        }
                                    ),
                                ),
                                AuthenticationAudit {
                                    session_id: session_id.clone(),
                                    attempt_id: uuid::Uuid::now_v7().to_string(),
                                    mechanism: "mongodb_scram_sha_256".into(),
                                    identity: Some(active.username),
                                    outcome: if authenticated {
                                        AuthenticationOutcome::Accepted
                                    } else {
                                        AuthenticationOutcome::Rejected
                                    },
                                    material: Some(result.material),
                                },
                            );
                            if authenticated {
                                doc! { "conversationId": active.id, "done": true, "payload": binary(result.server_final.as_bytes()), "ok": 1.0 }
                            } else {
                                failure(18, "Authentication failed")
                            }
                        }
                        Err(_) => failure(18, "Invalid SCRAM final message"),
                    }
                }
                _ => failure(18, "Invalid authentication conversation"),
            },
            _ => service_response(&request, &ctx.config, authenticated),
        };
        stream
            .write_all(&build_response(&request, &response)?)
            .await?;
        report_sim_log_async(
            ctx.callback_url.clone(),
            draft(
                &ctx,
                peer,
                "mongodb_command",
                format!("MongoDB {} command", request.command),
            ),
        );
    }
    Ok(())
}

/// 启动并发有界的服务，停止时统一回收连接任务。
#[allow(clippy::too_many_arguments)]
pub async fn start_mongodb_simulation(
    rule_id: String,
    rule_name: Option<String>,
    port: u16,
    callback_url: String,
    node_id: String,
    config: SimMongodbConfig,
    listener: TcpListener,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    tracing::info!(rule = %rule_name.unwrap_or_default(), port, "MongoDB simulation started");
    let ctx = Arc::new(Context {
        rule_id,
        callback_url,
        node_id,
        port,
        config,
    });
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if connections.len() < 128 => {
                let (stream, peer) = accepted.context("failed to accept MongoDB connection")?;
                let ctx = ctx.clone();
                connections.spawn(async move {
                    match tokio::time::timeout(std::time::Duration::from_secs(300), handle(ctx, stream, peer)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => tracing::debug!(%peer, %error, "MongoDB connection ended"),
                        Err(_) => tracing::debug!(%peer, "MongoDB session timed out"),
                    }
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            _ = &mut shutdown_rx => {
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(document: Document) -> Vec<u8> {
        let mut body = vec![0, 0, 0, 0, 0];
        body.extend_from_slice(&document.to_vec().unwrap());
        let mut message = ((16 + body.len()) as i32).to_le_bytes().to_vec();
        for value in [42_i32, 0, OP_MSG] {
            message.extend_from_slice(&value.to_le_bytes());
        }
        message.extend_from_slice(&body);
        message
    }

    #[tokio::test]
    async fn http_misuse_is_bounded_and_does_not_return_database_status() {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        writer.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        assert!(matches!(
            read_request(&mut reader).await.unwrap(),
            Some(Incoming::HttpDiagnostic)
        ));
        let reply = http_diagnostic();
        let text = std::str::from_utf8(&reply).unwrap();
        let (headers, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(headers.contains(&format!("Content-Length: {}", body.len())));
        assert!(!body.contains("version") && !body.contains("uptime"));
    }

    #[test]
    fn legacy_server_status_retains_namespace_and_requires_authentication() {
        let bytes = vec![
            0x41, 0, 0, 0, 0x3a, 0x30, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xd4, 7, 0, 0, 0, 0, 0, 0,
            b't', b'e', b's', b't', b'.', b'$', b'c', b'm', b'd', 0, 0, 0, 0, 0, 0xff, 0xff, 0xff,
            0xff, 0x1b, 0, 0, 0, 1, b's', b'e', b'r', b'v', b'e', b'r', b'S', b't', b'a', b't',
            b'u', b's', 0, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f, 0,
        ];
        let request = parse_request(&bytes).unwrap();
        assert_eq!(request.database, "test");
        let config = SimMongodbConfig {
            require_auth: Some(true),
            ..Default::default()
        };
        let response = service_response(&request, &config, false);
        assert_eq!(response.get_i32("code").unwrap(), 13);
        assert!(
            response
                .get_str("errmsg")
                .unwrap()
                .contains("not authorized on test")
        );
        assert!(!response.contains_key("version") && !response.contains_key("uptime"));
        assert!(service_response(&request, &config, true).contains_key("version"));
    }

    #[test]
    fn command_name_comes_from_first_bson_field_and_reply_preserves_id() {
        let bytes = message(doc! { "ping": 1, "ignored": "buildInfo" });
        let request = parse_request(&bytes).unwrap();
        assert_eq!(request.command, "ping");
        let response = build_response(&request, &doc! { "ok": 1.0 }).unwrap();
        assert_eq!(read_i32_le(&response, 8).unwrap(), 42);
        assert_eq!(read_i32_le(&response, 12).unwrap(), OP_MSG);
    }

    #[test]
    fn malformed_and_deep_documents_are_rejected() {
        let bytes = message(doc! { "hello": 1 });
        for length in 0..bytes.len() {
            assert!(parse_request(&bytes[..length]).is_err());
        }
        let mut nested = doc! { "value": 1 };
        for _ in 0..20 {
            nested = doc! { "nested": nested };
        }
        assert!(parse_request(&message(doc! { "hello": 1, "nested": nested })).is_err());
    }

    #[test]
    fn protected_queries_require_authentication() {
        let request = parse_request(&message(doc! { "listDatabases": 1 })).unwrap();
        let config = SimMongodbConfig {
            require_auth: Some(true),
            ..Default::default()
        };
        assert_eq!(
            service_response(&request, &config, false)
                .get_i32("code")
                .unwrap(),
            13
        );
        assert_eq!(
            service_response(&request, &config, true)
                .get_f64("ok")
                .unwrap(),
            1.0
        );
    }

    #[test]
    fn duplicate_bson_keys_are_rejected_before_document_conversion() {
        let original = doc! { "hello": 1 }.to_vec().unwrap();
        let field = &original[4..original.len() - 1];
        let mut duplicate = ((5 + field.len() * 2) as i32).to_le_bytes().to_vec();
        duplicate.extend_from_slice(field);
        duplicate.extend_from_slice(field);
        duplicate.push(0);
        let raw = RawDocument::from_bytes(&duplicate).unwrap();
        assert!(validate_document(raw, 0, &mut 0).is_err());
    }

    #[test]
    fn legacy_query_replies_keep_the_original_request_id() {
        let mut body = 4_i32.to_le_bytes().to_vec();
        body.extend_from_slice(b"admin.$cmd\0");
        body.extend_from_slice(&0_i32.to_le_bytes());
        body.extend_from_slice(&(-1_i32).to_le_bytes());
        body.extend_from_slice(&doc! { "buildInfo": 1 }.to_vec().unwrap());
        let mut bytes = ((16 + body.len()) as i32).to_le_bytes().to_vec();
        for value in [42_i32, 0, OP_QUERY] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&body);
        let request = parse_request(&bytes).unwrap();
        let response = build_response(
            &request,
            &service_response(&request, &SimMongodbConfig::default(), false),
        )
        .unwrap();
        assert_eq!(read_i32_le(&response, 8).unwrap(), 42);
        assert_eq!(read_i32_le(&response, 12).unwrap(), OP_REPLY);
    }
}
