//! MySQL 随机挑战、TLS、两种认证插件与有限查询。

use super::{DatabaseContext, report, report_authentication, run_database_simulation};
use crate::simulation::config::SimDatabaseConfig;
use crate::simulation::transport::{TcpListener, TcpStream};
use anyhow::{Context, bail};
use protocol_simulation_common::{
    AuthenticationAudit, AuthenticationMaterial, AuthenticationOutcome,
};
use sha1::{Digest, Sha1};
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

const CLIENT_SSL: u32 = 0x0000_0800;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 0x0020_0000;
const SERVER_CAPABILITIES: u32 = 0x0000_0001
    | CLIENT_CONNECT_WITH_DB
    | CLIENT_PROTOCOL_41
    | CLIENT_SECURE_CONNECTION
    | CLIENT_PLUGIN_AUTH;
const MAX_PACKET_SIZE: usize = 64 * 1024;
const DEFAULT_SERVER_VERSION: &str = "8.0.36-veydeck";

struct HandshakeResponse<'a> {
    username: &'a str,
    auth_response: &'a [u8],
    database: Option<&'a str>,
    plugin: Option<&'a str>,
}

fn packet(sequence: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut packet = vec![len as u8, (len >> 8) as u8, (len >> 16) as u8, sequence];
    packet.extend_from_slice(payload);
    packet
}

async fn read_packet<Stream>(stream: &mut Stream) -> anyhow::Result<Option<(u8, Vec<u8>)>>
where
    Stream: AsyncRead + Unpin,
{
    tokio::time::timeout(crate::simulation::wire::IDLE_TIMEOUT, async {
        let first = match stream.read_u8().await {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let second = stream.read_u8().await?;
        let third = stream.read_u8().await?;
        let length = usize::from(first) | (usize::from(second) << 8) | (usize::from(third) << 16);
        if length > MAX_PACKET_SIZE {
            bail!("MySQL packet exceeds simulation limit: {length}");
        }
        let sequence = stream.read_u8().await?;
        let mut payload = vec![0; length];
        stream.read_exact(&mut payload).await?;
        Ok(Some((sequence, payload)))
    })
    .await?
}

fn handshake(version: &str, seed: &[u8; 20], method: &str, tls_available: bool) -> Vec<u8> {
    let capabilities = SERVER_CAPABILITIES | if tls_available { CLIENT_SSL } else { 0 };
    let mut payload = vec![0x0a];
    payload.extend_from_slice(version.as_bytes());
    payload.push(0);
    payload.extend_from_slice(&1_u32.to_le_bytes());
    payload.extend_from_slice(&seed[..8]);
    payload.push(0);
    payload.extend_from_slice(&(capabilities as u16).to_le_bytes());
    payload.push(0x21);
    payload.extend_from_slice(&0x0002_u16.to_le_bytes());
    payload.extend_from_slice(&((capabilities >> 16) as u16).to_le_bytes());
    payload.push(21);
    payload.extend_from_slice(&[0; 10]);
    payload.extend_from_slice(&seed[8..]);
    payload.push(0);
    payload.extend_from_slice(method.as_bytes());
    payload.push(0);
    packet(0, &payload)
}

fn take_cstring<'a>(input: &'a [u8], offset: &mut usize) -> anyhow::Result<&'a str> {
    let remaining = input
        .get(*offset..)
        .context("MySQL handshake response is truncated")?;
    let length = remaining
        .iter()
        .position(|byte| *byte == 0)
        .context("MySQL handshake response contains an unterminated string")?;
    let value = std::str::from_utf8(&remaining[..length])
        .context("MySQL handshake response contains invalid UTF-8")?;
    *offset += length + 1;
    Ok(value)
}

fn read_lenenc_integer(input: &[u8], offset: &mut usize) -> anyhow::Result<usize> {
    let first = *input
        .get(*offset)
        .context("MySQL length-encoded integer is missing")?;
    *offset += 1;
    match first {
        0..=250 => Ok(usize::from(first)),
        0xfc => {
            let bytes: [u8; 2] = input
                .get(*offset..*offset + 2)
                .context("MySQL length-encoded integer is truncated")?
                .try_into()?;
            *offset += 2;
            Ok(usize::from(u16::from_le_bytes(bytes)))
        }
        _ => bail!("unsupported MySQL length-encoded integer"),
    }
}

fn parse_handshake_response(payload: &[u8]) -> anyhow::Result<HandshakeResponse<'_>> {
    if payload.len() < 32 {
        bail!("MySQL handshake response is too short");
    }
    let capabilities = u32::from_le_bytes(payload[..4].try_into()?);
    if capabilities & CLIENT_PROTOCOL_41 == 0 {
        bail!("MySQL client does not support protocol 4.1");
    }
    let mut offset = 32;
    let username = take_cstring(payload, &mut offset)?;
    let auth_length = if capabilities & CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
        read_lenenc_integer(payload, &mut offset)?
    } else if capabilities & CLIENT_SECURE_CONNECTION != 0 {
        let length = usize::from(
            *payload
                .get(offset)
                .context("MySQL authentication response length is missing")?,
        );
        offset += 1;
        length
    } else {
        payload[offset..]
            .iter()
            .position(|byte| *byte == 0)
            .context("MySQL authentication response is unterminated")?
    };
    anyhow::ensure!(
        auth_length <= 128,
        "MySQL authentication proof exceeds size limit"
    );
    let auth_response = payload
        .get(offset..offset + auth_length)
        .context("MySQL authentication response is truncated")?;
    offset += auth_length;
    if capabilities & (CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA | CLIENT_SECURE_CONNECTION) == 0 {
        offset += 1;
    }
    let database = if capabilities & CLIENT_CONNECT_WITH_DB != 0 {
        Some(take_cstring(payload, &mut offset)?)
    } else {
        None
    };
    let plugin = if capabilities & CLIENT_PLUGIN_AUTH != 0 {
        Some(take_cstring(payload, &mut offset)?)
    } else {
        None
    };
    anyhow::ensure!(username.len() <= 1024, "MySQL username exceeds size limit");
    Ok(HandshakeResponse {
        username,
        auth_response,
        database,
        plugin,
    })
}

fn native_password_response(password: &str, seed: &[u8; 20]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let first = Sha1::digest(password.as_bytes());
    let second = Sha1::digest(first);
    let mut challenge = Sha1::new();
    challenge.update(seed);
    challenge.update(second);
    let challenge = challenge.finalize();
    let mut response = [0; 20];
    for (index, value) in response.iter_mut().enumerate() {
        *value = first[index] ^ challenge[index];
    }
    response.to_vec()
}

/// 计算 caching_sha2_password 的快速认证证明。
fn caching_password_response(password: &str, seed: &[u8; 20]) -> Vec<u8> {
    use ring::digest::{Context, SHA256, digest};
    if password.is_empty() {
        return Vec::new();
    }
    let first = digest(&SHA256, password.as_bytes());
    let second = digest(&SHA256, first.as_ref());
    let mut context = Context::new(&SHA256);
    context.update(second.as_ref());
    context.update(seed);
    let third = context.finish();
    first
        .as_ref()
        .iter()
        .zip(third.as_ref())
        .map(|(a, b)| a ^ b)
        .collect()
}

fn credentials_match(
    config: &SimDatabaseConfig,
    username: &str,
    auth_response: &[u8],
    seed: &[u8; 20],
    method: &str,
) -> bool {
    config.credentials.as_ref().is_some_and(|credentials| {
        credentials.iter().any(|credential| {
            let expected = if method == "mysql_native_password" {
                native_password_response(&credential.password, seed)
            } else {
                caching_password_response(&credential.password, seed)
            };
            credential.username == username && bool::from(expected.as_slice().ct_eq(auth_response))
        })
    })
}

fn database_exists(config: &SimDatabaseConfig, database: Option<&str>) -> bool {
    database.is_none_or(|database| {
        config
            .databases
            .as_ref()
            .is_none_or(|databases| databases.iter().any(|item| item == database))
    })
}

fn ok_packet(sequence: u8) -> Vec<u8> {
    packet(sequence, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])
}

fn error_packet(sequence: u8, code: u16, sql_state: &str, message: &str) -> Vec<u8> {
    let mut payload = vec![0xff];
    payload.extend_from_slice(&code.to_le_bytes());
    payload.push(b'#');
    payload.extend_from_slice(sql_state.as_bytes());
    payload.extend_from_slice(message.as_bytes());
    packet(sequence, &payload)
}

fn push_lenenc_string(payload: &mut Vec<u8>, value: &str) {
    payload.push(value.len() as u8);
    payload.extend_from_slice(value.as_bytes());
}

fn column_definition(name: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    for value in ["def", "", "", "", name, ""] {
        push_lenenc_string(&mut payload, value);
    }
    payload.push(0x0c);
    payload.extend_from_slice(&0x0021_u16.to_le_bytes());
    payload.extend_from_slice(&1024_u32.to_le_bytes());
    payload.push(0xfd);
    payload.extend_from_slice(&0_u16.to_le_bytes());
    payload.push(0);
    payload.extend_from_slice(&[0, 0]);
    payload
}

async fn write_text_result<Stream>(
    stream: &mut Stream,
    column: &str,
    value: &str,
) -> anyhow::Result<()>
where
    Stream: AsyncWrite + Unpin,
{
    stream.write_all(&packet(1, &[1])).await?;
    stream
        .write_all(&packet(2, &column_definition(column)))
        .await?;
    stream.write_all(&packet(3, &[0xfe, 0, 0, 2, 0])).await?;
    let mut row = Vec::new();
    push_lenenc_string(&mut row, value);
    stream.write_all(&packet(4, &row)).await?;
    stream.write_all(&packet(5, &[0xfe, 0, 0, 2, 0])).await?;
    Ok(())
}

fn normalize_query(query: &str) -> String {
    query
        .trim()
        .trim_end_matches(';')
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn configured_query_response<'a>(config: &'a SimDatabaseConfig, query: &str) -> Option<&'a str> {
    let normalized = normalize_query(query);
    config.query_responses.as_ref().and_then(|responses| {
        responses.iter().find_map(|(configured, response)| {
            (normalize_query(configured) == normalized).then_some(response.as_str())
        })
    })
}

/// 每个连接使用独立的非零随机挑战，防止旧证明重放。
fn random_seed() -> [u8; 20] {
    let mut seed: [u8; 20] = rand::random();
    for byte in &mut seed {
        if *byte == 0 {
            *byte = 1;
        }
    }
    seed
}

#[cfg(test)]
async fn serve_session<Stream, Observer>(
    config: &SimDatabaseConfig,
    stream: &mut Stream,
    observe: Observer,
) -> anyhow::Result<()>
where
    Stream: AsyncRead + AsyncWrite + Unpin,
    Observer: FnMut(&str, String, &[u8]),
{
    let seed = random_seed();
    let method = config
        .authentication_method
        .as_deref()
        .unwrap_or("caching_sha2_password");
    stream
        .write_all(&handshake(
            config
                .server_version
                .as_deref()
                .unwrap_or(DEFAULT_SERVER_VERSION),
            &seed,
            method,
            false,
        ))
        .await?;
    let Some((sequence, payload)) = read_packet(stream).await? else {
        return Ok(());
    };
    anyhow::ensure!(sequence == 1, "unexpected MySQL handshake sequence");
    serve_after_handshake(
        config,
        stream,
        seed,
        sequence,
        payload,
        false,
        observe,
        |_| {},
    )
    .await
}

/// 在实际传输状态下完成插件协商和认证，再进入有限查询循环。
#[allow(clippy::too_many_arguments)]
async fn serve_after_handshake<Stream, Observer, AuthObserver>(
    config: &SimDatabaseConfig,
    stream: &mut Stream,
    seed: [u8; 20],
    sequence: u8,
    response_payload: Vec<u8>,
    secure: bool,
    mut observe: Observer,
    mut observe_auth: AuthObserver,
) -> anyhow::Result<()>
where
    Stream: AsyncRead + AsyncWrite + Unpin,
    Observer: FnMut(&str, String, &[u8]),
    AuthObserver: FnMut(AuthenticationAudit),
{
    let server_version = config
        .server_version
        .as_deref()
        .unwrap_or(DEFAULT_SERVER_VERSION);
    let method = config
        .authentication_method
        .as_deref()
        .unwrap_or("caching_sha2_password");
    let response = parse_handshake_response(&response_payload)?;
    let mut next_sequence = sequence.wrapping_add(1);
    let mut proof = response.auth_response.to_vec();
    if response.plugin.is_some_and(|plugin| plugin != method) {
        let mut switch = vec![0xfe];
        switch.extend_from_slice(method.as_bytes());
        switch.push(0);
        switch.extend_from_slice(&seed);
        switch.push(0);
        stream.write_all(&packet(next_sequence, &switch)).await?;
        next_sequence = next_sequence.wrapping_add(1);
        let Some((sequence, payload)) = read_packet(stream).await? else {
            return Ok(());
        };
        anyhow::ensure!(
            sequence == next_sequence,
            "unexpected MySQL authentication switch sequence"
        );
        anyhow::ensure!(
            payload.len() <= 128,
            "MySQL switched authentication proof exceeds size limit"
        );
        proof = payload;
        next_sequence = next_sequence.wrapping_add(1);
    }
    let (accepted, material) = if method == "caching_sha2_password" && secure {
        // 完整密码交换严格限定于实际已经加密的连接。
        stream.write_all(&packet(next_sequence, &[1, 4])).await?;
        next_sequence = next_sequence.wrapping_add(1);
        let Some((sequence, password)) = read_packet(stream).await? else {
            return Ok(());
        };
        anyhow::ensure!(
            sequence == next_sequence && password.len() <= 4097 && password.ends_with(&[0]),
            "invalid MySQL full authentication response"
        );
        next_sequence = next_sequence.wrapping_add(1);
        let password = &password[..password.len() - 1];
        let accepted = config
            .credentials
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|credential| {
                credential.username == response.username
                    && bool::from(credential.password.as_bytes().ct_eq(password))
            });
        (
            accepted,
            AuthenticationMaterial::Password {
                password_hex: crate::simulation::common::encode_hex(password),
            },
        )
    } else {
        let accepted = credentials_match(config, response.username, &proof, &seed, method);
        if accepted && method == "caching_sha2_password" {
            stream.write_all(&packet(next_sequence, &[1, 3])).await?;
            next_sequence = next_sequence.wrapping_add(1);
        }
        (
            accepted,
            AuthenticationMaterial::ChallengeResponse {
                challenge_hex: crate::simulation::common::encode_hex(&seed),
                response_hex: crate::simulation::common::encode_hex(&proof),
            },
        )
    };
    observe_auth(AuthenticationAudit {
        session_id: uuid::Uuid::now_v7().to_string(),
        attempt_id: uuid::Uuid::now_v7().to_string(),
        mechanism: method.into(),
        identity: Some(response.username.into()),
        outcome: if accepted {
            AuthenticationOutcome::Accepted
        } else {
            AuthenticationOutcome::Rejected
        },
        material: Some(material),
    });
    if !accepted {
        stream
            .write_all(&error_packet(
                next_sequence,
                1045,
                "28000",
                "Access denied by Veydeck simulation",
            ))
            .await?;
        return Ok(());
    }
    if !database_exists(config, response.database) {
        stream
            .write_all(&error_packet(
                next_sequence,
                1049,
                "42000",
                "Unknown database",
            ))
            .await?;
        return Ok(());
    }
    stream.write_all(&ok_packet(next_sequence)).await?;

    while let Some((_, command)) = read_packet(stream).await? {
        let Some((&command_code, body)) = command.split_first() else {
            continue;
        };
        match command_code {
            0x01 => break,
            0x0e => stream.write_all(&ok_packet(1)).await?,
            0x03 => {
                let query =
                    std::str::from_utf8(body).context("MySQL query contains invalid UTF-8")?;
                observe("query", format!("MySQL query received: {query}"), body);
                if normalize_query(query) == "select version()" {
                    write_text_result(stream, "VERSION()", server_version).await?;
                } else if normalize_query(query).starts_with("set names ")
                    || normalize_query(query).starts_with("set autocommit")
                {
                    stream.write_all(&ok_packet(1)).await?;
                } else if let Some(response) = configured_query_response(config, query) {
                    write_text_result(stream, "result", response).await?;
                } else {
                    stream
                        .write_all(&error_packet(
                            1,
                            1235,
                            "42000",
                            "Query is not supported by Veydeck simulation",
                        ))
                        .await?;
                }
            }
            _ => {
                stream
                    .write_all(&error_packet(
                        1,
                        1047,
                        "08S01",
                        "Command is not supported by Veydeck simulation",
                    ))
                    .await?;
            }
        }
    }
    Ok(())
}

async fn handle(
    context: Arc<DatabaseContext>,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> anyhow::Result<()> {
    report(&context, peer, "connection", "MySQL client connected", &[]);
    let seed = random_seed();
    let method = context
        .config
        .authentication_method
        .as_deref()
        .unwrap_or("caching_sha2_password");
    stream
        .write_all(&handshake(
            context
                .config
                .server_version
                .as_deref()
                .unwrap_or(DEFAULT_SERVER_VERSION),
            &seed,
            method,
            stream.can_upgrade(),
        ))
        .await?;
    let Some((mut sequence, mut payload)) = read_packet(&mut stream).await? else {
        return Ok(());
    };
    anyhow::ensure!(sequence == 1, "unexpected MySQL handshake sequence");
    let flags = payload
        .get(..4)
        .map(|bytes| {
            u32::from_le_bytes(bytes.try_into().expect("capability flags have four bytes"))
        })
        .unwrap_or(0);
    if flags & CLIENT_SSL != 0 {
        anyhow::ensure!(
            payload.len() == 32 && stream.can_upgrade(),
            "invalid or unavailable MySQL SSL request"
        );
        stream = stream.upgrade(Vec::new()).await?;
        let Some(response) = read_packet(&mut stream).await? else {
            return Ok(());
        };
        (sequence, payload) = response;
        anyhow::ensure!(sequence == 2, "unexpected MySQL TLS handshake sequence");
    }
    let secure = stream.is_encrypted();
    serve_after_handshake(
        &context.config,
        &mut stream,
        seed,
        sequence,
        payload,
        secure,
        |event_type, summary, payload| report(&context, peer, event_type, summary, payload),
        |audit| report_authentication(&context, peer, audit),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn start_mysql_simulation(
    rule_id: String,
    rule_name: Option<String>,
    port: u16,
    callback_url: String,
    node_id: String,
    config: SimDatabaseConfig,
    listener: TcpListener,
    shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    run_database_simulation(
        "mysql",
        rule_id,
        rule_name,
        port,
        callback_url,
        node_id,
        config,
        listener,
        shutdown_rx,
        handle,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{native_password_response, packet, read_packet, serve_session};
    use protocol_simulation_common::{Credential, SimDatabaseConfig};
    use tokio::io::AsyncWriteExt;

    fn config() -> SimDatabaseConfig {
        SimDatabaseConfig {
            server_version: Some("8.0.36-veydeck".to_string()),
            credentials: Some(vec![Credential {
                username: "root".to_string(),
                password: "root".to_string(),
            }]),
            databases: Some(vec!["mysql".to_string()]),
            query_responses: None,
            authentication_method: Some("mysql_native_password".into()),
        }
    }

    fn handshake_response(password: &str, seed: &[u8; 20]) -> Vec<u8> {
        let capabilities =
            super::CLIENT_PROTOCOL_41 | super::CLIENT_SECURE_CONNECTION | super::CLIENT_PLUGIN_AUTH;
        let mut payload = Vec::new();
        payload.extend_from_slice(&capabilities.to_le_bytes());
        payload.extend_from_slice(&0_u32.to_le_bytes());
        payload.push(0x21);
        payload.extend_from_slice(&[0; 23]);
        payload.extend_from_slice(b"root\0");
        let auth = native_password_response(password, seed);
        payload.push(auth.len() as u8);
        payload.extend_from_slice(&auth);
        payload.extend_from_slice(b"mysql_native_password\0");
        packet(1, &payload)
    }

    async fn authenticate(stream: &mut tokio::io::DuplexStream, password: &str) -> (u8, Vec<u8>) {
        let (_, handshake) = read_packet(stream).await.unwrap().unwrap();
        assert!(
            handshake
                .windows(b"8.0.36-veydeck".len())
                .any(|value| value == b"8.0.36-veydeck")
        );
        let version_end = 1 + handshake[1..].iter().position(|byte| *byte == 0).unwrap();
        let start = version_end + 1 + 4;
        let mut seed = [0; 20];
        seed[..8].copy_from_slice(&handshake[start..start + 8]);
        seed[8..].copy_from_slice(&handshake[start + 27..start + 39]);
        stream
            .write_all(&handshake_response(password, &seed))
            .await
            .unwrap();
        read_packet(stream).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn configured_weak_password_authenticates_successfully() {
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        let config = config();
        let server_task = tokio::spawn(async move {
            serve_session(&config, &mut server, |_, _, _| {})
                .await
                .unwrap();
        });

        let (sequence, response) = authenticate(&mut client, "root").await;
        assert_eq!(sequence, 2);
        assert_eq!(response.first(), Some(&0x00));

        client.write_all(&packet(0, &[0x01])).await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_password_is_rejected() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let config = config();
        let server_task = tokio::spawn(async move {
            serve_session(&config, &mut server, |_, _, _| {})
                .await
                .unwrap();
        });

        let (_, response) = authenticate(&mut client, "wrong").await;
        assert_eq!(response.first(), Some(&0xff));
        assert_eq!(u16::from_le_bytes(response[1..3].try_into().unwrap()), 1045);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn select_version_returns_configured_version() {
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        let config = config();
        let server_task = tokio::spawn(async move {
            serve_session(&config, &mut server, |_, _, _| {})
                .await
                .unwrap();
        });
        let _ = authenticate(&mut client, "root").await;
        client
            .write_all(&packet(0, b"\x03SELECT VERSION();"))
            .await
            .unwrap();

        let mut packets = Vec::new();
        for _ in 0..5 {
            packets.push(read_packet(&mut client).await.unwrap().unwrap().1);
        }
        assert!(
            packets
                .iter()
                .any(|payload| payload.ends_with(b"8.0.36-veydeck"))
        );

        client.write_all(&packet(0, &[0x01])).await.unwrap();
        server_task.await.unwrap();
    }

    #[test]
    fn captured_proofs_cannot_be_replayed_against_a_new_challenge() {
        let old_seed = super::random_seed();
        let new_seed = super::random_seed();
        assert_ne!(old_seed, new_seed);
        for method in ["mysql_native_password", "caching_sha2_password"] {
            let proof = if method == "mysql_native_password" {
                super::native_password_response("root", &old_seed)
            } else {
                super::caching_password_response("root", &old_seed)
            };
            assert!(super::credentials_match(
                &config(),
                "root",
                &proof,
                &old_seed,
                method
            ));
            assert!(!super::credentials_match(
                &config(),
                "root",
                &proof,
                &new_seed,
                method
            ));
            assert!(!super::credentials_match(
                &config(),
                "missing",
                &proof,
                &old_seed,
                method
            ));
        }
    }
}
