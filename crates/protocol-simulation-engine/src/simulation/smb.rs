//! SMB2 协商及有界 NTLMv2 认证。
mod ntlm;
mod share;
mod spnego;
use super::common::{SimLogDraft, encode_hex, report_sim_log_async};
use super::config::SimSmbConfig;
use super::wire::{read_netbios, tlv};
use crate::simulation::transport::{TcpListener, TcpStream};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;

struct Context {
    rule_id: String,
    callback_url: String,
    node_id: String,
    port: u16,
    config: SimSmbConfig,
}

const NTLM_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;

/// 将协议命令号转换为可检索的审计名称。
fn command_name(command: u16) -> &'static str {
    match command {
        0 => "NEGOTIATE",
        1 => "SESSION_SETUP",
        2 => "LOGOFF",
        3 => "TREE_CONNECT",
        4 => "TREE_DISCONNECT",
        5 => "CREATE",
        6 => "CLOSE",
        8 => "READ",
        9 => "WRITE",
        11 => "IOCTL",
        13 => "ECHO",
        14 => "QUERY_DIRECTORY",
        16 => "QUERY_INFO",
        17 => "SET_INFO",
        _ => "OTHER",
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> anyhow::Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or_else(|| anyhow::anyhow!("truncated SMB field"))?
            .try_into()?,
    ))
}

fn header(request: &[u8], command: u16, status: u32, session: u64) -> Vec<u8> {
    let mut out = vec![0; 64];
    out[..4].copy_from_slice(b"\xfeSMB");
    out[4..6].copy_from_slice(&64_u16.to_le_bytes());
    out[8..12].copy_from_slice(&status.to_le_bytes());
    out[12..14].copy_from_slice(&command.to_le_bytes());
    out[14..16].copy_from_slice(&1_u16.to_le_bytes());
    out[16..20].copy_from_slice(&1_u32.to_le_bytes());
    if request.starts_with(b"\xfeSMB") {
        out[24..40].copy_from_slice(&request[24..40]);
    }
    out[40..48].copy_from_slice(&session.to_le_bytes());
    out
}

fn error(request: &[u8], command: u16, status: u32) -> Vec<u8> {
    [
        header(
            request,
            command,
            status,
            if request.starts_with(b"\xfeSMB") {
                request
                    .get(40..48)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(u64::from_le_bytes)
                    .unwrap_or(0)
            } else {
                0
            },
        ),
        vec![9, 0, 0, 0, 0, 0, 0, 0, 0],
    ]
    .concat()
}

fn negotiate(request: &[u8]) -> anyhow::Result<Vec<u8>> {
    let dialect = if request.starts_with(b"\xffSMB") {
        anyhow::ensure!(
            request.get(4) == Some(&0x72) && request.windows(9).any(|s| s == b"SMB 2.002"),
            "SMB1 is unsupported; SMB2 upgrade required"
        );
        0x0202_u16
    } else {
        anyhow::ensure!(
            u16_at(request, 64)? == 36,
            "invalid SMB2 negotiate structure"
        );
        let count = usize::from(u16_at(request, 66)?);
        anyhow::ensure!(
            count > 0 && request.len() >= 100 + count * 2,
            "truncated dialect list"
        );
        let offered = &request[100..100 + count * 2];
        [0x0210_u16, 0x0202]
            .into_iter()
            .find(|d| {
                offered
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .any(|v| *v == d.to_le_bytes())
            })
            .unwrap_or(0)
    };
    if dialect == 0 {
        return Ok(error(request, 0, 0xc000_00bb));
    }
    // GSS-API SPNEGO NegTokenInit advertises NTLM without claiming Kerberos.
    let token = tlv(
        0x60,
        &[
            tlv(6, &[0x2b, 6, 1, 5, 5, 2]),
            tlv(0xa0, &tlv(0x30, &tlv(0xa0, &tlv(0x30, &tlv(6, NTLM_OID))))),
        ]
        .concat(),
    );
    let mut body = vec![0; 64];
    body[0..2].copy_from_slice(&65_u16.to_le_bytes());
    body[2..4].copy_from_slice(&3_u16.to_le_bytes());
    body[4..6].copy_from_slice(&dialect.to_le_bytes());
    body[8..24].copy_from_slice(b"VeydeckSMB2Sim01");
    for offset in [28, 32, 36] {
        body[offset..offset + 4].copy_from_slice(&65536_u32.to_le_bytes());
    }
    let now = ((chrono::Utc::now().timestamp() as u64) + 11_644_473_600) * 10_000_000;
    body[40..48].copy_from_slice(&now.to_le_bytes());
    body[56..58].copy_from_slice(&128_u16.to_le_bytes());
    body[58..60].copy_from_slice(&(token.len() as u16).to_le_bytes());
    Ok([header(request, 0, 0, 0), body, token].concat())
}

fn utf16(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn security_buffer(length: usize, offset: usize) -> Vec<u8> {
    [
        (length as u16).to_le_bytes().to_vec(),
        (length as u16).to_le_bytes().to_vec(),
        (offset as u32).to_le_bytes().to_vec(),
    ]
    .concat()
}

fn ntlm_challenge(config: &SimSmbConfig) -> Vec<u8> {
    let server = utf16(config.server_name.as_deref().unwrap_or("Veydeck"));
    let domain = utf16(config.domain.as_deref().unwrap_or("LAB"));
    let mut info = Vec::new();
    for (id, value) in [(1_u16, &server), (2, &domain), (3, &server), (4, &domain)] {
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(&(value.len() as u16).to_le_bytes());
        info.extend_from_slice(value);
    }
    info.extend_from_slice(&[0; 4]);
    let mut out = b"NTLMSSP\0".to_vec();
    out.extend_from_slice(&2_u32.to_le_bytes());
    out.extend_from_slice(&security_buffer(server.len(), 48));
    out.extend_from_slice(&0x608a_0215_u32.to_le_bytes());
    out.extend_from_slice(&rand::random::<[u8; 8]>());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&security_buffer(info.len(), 48 + server.len()));
    out.extend_from_slice(&server);
    out.extend_from_slice(&info);
    out
}

/// 同一连接上尚未完成的 NTLM 握手，不输出握手材料的调试信息。
struct PendingAuthentication {
    challenge: [u8; 8],
    negotiate: Vec<u8>,
    challenge_message: Vec<u8>,
    mechanisms: Vec<u8>,
}

/// 计算 SMB 2.0.2/2.1 的 HMAC-SHA256 签名。
fn sign(message: &mut [u8], key: &[u8; 16]) {
    message[16] |= 8;
    message[48..64].fill(0);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let signature = ring::hmac::sign(&key, message);
    message[48..64].copy_from_slice(&signature.as_ref()[..16]);
}

/// 验证请求的签名位、会话标识及完整消息签名。
fn valid_signature(message: &[u8], key: &[u8; 16]) -> bool {
    use subtle::ConstantTimeEq;
    if message.len() < 64 || message[16] & 8 == 0 || message[40..48] != 1_u64.to_le_bytes() {
        return false;
    }
    let mut expected = message.to_vec();
    sign(&mut expected, key);
    bool::from(expected[48..64].ct_eq(&message[48..64]))
}

fn session_setup(
    config: &SimSmbConfig,
    request: &[u8],
    pending: &mut Option<PendingAuthentication>,
    session_key: &mut Option<[u8; 16]>,
    audit: &mut Option<ntlm::Authentication>,
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        u16_at(request, 64)? == 25,
        "invalid SMB2 session setup structure"
    );
    let offset = usize::from(u16_at(request, 76)?);
    let length = usize::from(u16_at(request, 78)?);
    anyhow::ensure!(offset >= 88, "invalid SMB security buffer offset");
    let security = request
        .get(offset..offset + length)
        .ok_or_else(|| anyhow::anyhow!("truncated SMB security buffer"))?;
    let security = spnego::parse(security)?;
    let ntlm = security.ntlm;
    if ntlm.starts_with(b"NTLMSSP\0\x03\0\0\0") {
        let challenge = pending.take();
        let parsed = ntlm::parse(ntlm)?;
        let session_matches = request.get(40..48) == Some(&1_u64.to_le_bytes());
        let mut server_mic = None;
        *session_key = if session_matches {
            challenge.and_then(|challenge| {
                let key = parsed.establish(
                    config.credentials.as_deref().unwrap_or_default(),
                    config.domain.as_deref().unwrap_or("LAB"),
                    &challenge.negotiate,
                    &challenge.challenge_message,
                )?;
                if let Some(mic) = security.mic {
                    use subtle::ConstantTimeEq;
                    let expected =
                        parsed.mechanism_signature(&key, &challenge.mechanisms, false)?;
                    if !bool::from(expected.as_slice().ct_eq(mic)) {
                        return None;
                    }
                    server_mic =
                        Some(parsed.mechanism_signature(&key, &challenge.mechanisms, true)?);
                }
                Some(key)
            })
        } else {
            None
        };
        let accepted = session_key.is_some();
        *audit = Some(parsed);
        return Ok(if accepted {
            let token = if security.wrapped {
                let mut fields = tlv(0xa0, &tlv(10, &[0]));
                if let Some(mic) = server_mic {
                    fields.extend(tlv(0xa3, &tlv(4, &mic)));
                }
                tlv(0xa1, &tlv(0x30, &fields))
            } else {
                Vec::new()
            };
            let mut body = vec![9, 0, 0, 0, 72, 0];
            body.extend((token.len() as u16).to_le_bytes());
            [header(request, 1, 0, 1), body, token].concat()
        } else {
            error(request, 1, STATUS_ACCESS_DENIED)
        });
    }
    *pending = None;
    if !ntlm.starts_with(b"NTLMSSP\0\x01\0\0\0") || ntlm.len() < 16 {
        return Ok(error(request, 1, STATUS_ACCESS_DENIED));
    }
    let challenge = ntlm_challenge(config);
    *session_key = None;
    *pending = Some(PendingAuthentication {
        challenge: challenge[24..32].try_into()?,
        negotiate: ntlm.to_vec(),
        challenge_message: challenge.clone(),
        mechanisms: security.mechanisms.unwrap_or(&[]).to_vec(),
    });
    let token = tlv(
        0xa1,
        &tlv(
            0x30,
            &[
                tlv(0xa0, &tlv(10, &[1])),
                tlv(0xa1, &tlv(6, NTLM_OID)),
                tlv(0xa2, &tlv(4, &challenge)),
            ]
            .concat(),
        ),
    );
    let mut body = vec![9, 0, 0, 0, 72, 0];
    body.extend_from_slice(&(token.len() as u16).to_le_bytes());
    Ok([header(request, 1, 0xc000_0016, 1), body, token].concat())
}

async fn handle(ctx: Arc<Context>, mut stream: TcpStream, peer: SocketAddr) -> anyhow::Result<()> {
    let mut share = share::Share::default();
    let mut negotiated = false;
    let mut pending = None;
    let mut session_key = None;
    let mut last_message_id = None;
    let session_id = uuid::Uuid::now_v7().to_string();
    let mut requests = 0usize;
    while let Some(request) = read_netbios(&mut stream).await? {
        requests += 1;
        anyhow::ensure!(requests <= 1024, "SMB request limit exceeded");
        let command = if request.starts_with(b"\xffSMB") {
            0
        } else {
            anyhow::ensure!(
                request.len() >= 64
                    && request.starts_with(b"\xfeSMB")
                    && u16_at(&request, 4)? == 64,
                "invalid SMB2 header"
            );
            anyhow::ensure!(
                request[20..24] == [0; 4],
                "compound SMB2 requests are unsupported"
            );
            u16_at(&request, 12)?
        };
        let challenge = pending
            .as_ref()
            .map(|value: &PendingAuthentication| value.challenge);
        let mut authentication = None;
        let message_id = if request.starts_with(b"\xfeSMB") {
            u64::from_le_bytes(request[24..32].try_into()?)
        } else {
            0
        };
        let replayed = last_message_id.is_some_and(|previous| message_id <= previous);
        let mut reply = if command > 1
            && session_key
                .as_ref()
                .is_some_and(|key| !valid_signature(&request, key) || replayed)
        {
            let mut denied = error(&request, command, STATUS_ACCESS_DENIED);
            denied[40..48].copy_from_slice(&1_u64.to_le_bytes());
            denied
        } else {
            match command {
                0 => {
                    share.clear();
                    pending = None;
                    session_key = None;
                    last_message_id = None;
                    let reply = negotiate(&request)?;
                    negotiated = reply[8..12] == [0; 4];
                    reply
                }
                1 if negotiated => {
                    share.clear();
                    session_setup(
                        &ctx.config,
                        &request,
                        &mut pending,
                        &mut session_key,
                        &mut authentication,
                    )?
                }
                2 if session_key.is_some() && request.get(64..68) == Some(&[4, 0, 0, 0]) => {
                    [header(&request, 2, 0, 1), vec![4, 0, 0, 0]].concat()
                }
                13 if session_key.is_some() && request.get(64..68) == Some(&[4, 0, 0, 0]) => {
                    [header(&request, 13, 0, 1), vec![4, 0, 0, 0]].concat()
                }
                _ if session_key.is_some() => share.handle(&request, command),
                _ => error(&request, command, STATUS_ACCESS_DENIED),
            }
        };
        if let Some(key) = session_key.as_ref() {
            if reply[8..12] == [0; 4] {
                last_message_id = Some(message_id);
            }
            sign(&mut reply, key);
        }

        if command == 2 && reply[8..12] == [0; 4] {
            share.clear();
            session_key = None;
            pending = None;
            last_message_id = None;
        }
        if let Some(authentication) = authentication {
            use protocol_simulation_common::{
                AuthenticationAudit, AuthenticationMaterial, AuthenticationOutcome,
            };
            let accepted = reply[8..12] == [0; 4];
            super::common::report_authentication(
                ctx.callback_url.clone(),
                SimLogDraft {
                    rule_id: ctx.rule_id.clone(),
                    node_id: ctx.node_id.clone(),
                    client_ip: peer.ip().to_string(),
                    client_port: peer.port(),
                    server_port: ctx.port,
                    event_type: "auth_attempt".into(),
                    detail_summary: format!(
                        "SMB NTLMv2 authentication {}",
                        if accepted { "accepted" } else { "rejected" }
                    ),
                    payload_hex: None,
                },
                AuthenticationAudit {
                    session_id: session_id.clone(),
                    attempt_id: uuid::Uuid::now_v7().to_string(),
                    mechanism: "ntlmv2".into(),
                    identity: Some(format!(
                        "{}\\{}",
                        authentication.domain, authentication.username
                    )),
                    outcome: if accepted {
                        AuthenticationOutcome::Accepted
                    } else {
                        AuthenticationOutcome::Rejected
                    },
                    material: challenge.map(|challenge| {
                        AuthenticationMaterial::ChallengeResponse {
                            challenge_hex: encode_hex(&challenge),
                            response_hex: encode_hex(&authentication.response),
                        }
                    }),
                },
            );
        }
        report_sim_log_async(
            ctx.callback_url.clone(),
            SimLogDraft {
                rule_id: ctx.rule_id.clone(),
                node_id: ctx.node_id.clone(),
                client_ip: peer.ip().to_string(),
                client_port: peer.port(),
                server_port: ctx.port,
                event_type: if command == 0 {
                    "connection"
                } else if matches!(command, 9 | 17) && reply[8..12] != [0; 4] {
                    "exploit_attempt"
                } else {
                    "smb_command"
                }
                .into(),
                detail_summary: format!(
                    "SMB2 {}: status 0x{:08x}",
                    command_name(command),
                    u32::from_le_bytes(reply[8..12].try_into()?)
                ),
                payload_hex: (command != 1).then(|| encode_hex(&request[..request.len().min(512)])),
            },
        );
        let length = (reply.len() as u32).to_be_bytes();
        let frame = [&length[..], &reply].concat();
        tokio::time::timeout(super::wire::IDLE_TIMEOUT, stream.write_all(&frame)).await??;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn start_smb_simulation(
    rule_id: String,
    rule_name: Option<String>,
    port: u16,
    callback_url: String,
    node_id: String,
    config: SimSmbConfig,
    listener: TcpListener,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    tracing::info!(rule = %rule_name.unwrap_or_default(), port, "SMB simulation started");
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
            _ = connections.join_next(), if !connections.is_empty() => {},
            result = listener.accept(), if connections.len() < 128 => {
                let (stream, peer) = result?;
                let ctx = Arc::clone(&ctx);
                connections.spawn(async move { if let Err(error) = handle(ctx, stream, peer).await {
                    tracing::debug!(%peer, %error, "SMB connection ended with error");
                }});
            }
            _ = &mut shutdown_rx => break,
        }
    }
    if tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn negotiate_selects_offered_dialect_and_preserves_message_id() {
        let mut request = header(&[], 0, 0, 0);
        request[24..32].copy_from_slice(&42_u64.to_le_bytes());
        let mut body = vec![0; 36];
        body[..2].copy_from_slice(&36_u16.to_le_bytes());
        body[2..4].copy_from_slice(&1_u16.to_le_bytes());
        request.extend(body);
        request.extend(0x0210_u16.to_le_bytes());
        let reply = negotiate(&request).unwrap();
        assert_eq!(u16_at(&reply, 68).unwrap(), 0x0210);
        assert_eq!(&reply[24..32], &42_u64.to_le_bytes());
        assert_eq!(u16_at(&reply, 120).unwrap(), 128);
        assert!(negotiate(&request[..100]).is_err());
    }
    #[test]
    fn ntlm_challenge_contains_configured_utf16_identity_and_valid_offsets() {
        let config = SimSmbConfig {
            server_name: Some("HOST".into()),
            domain: Some("DOMAIN".into()),
            ..Default::default()
        };
        let challenge = ntlm_challenge(&config);
        assert_eq!(&challenge[..12], b"NTLMSSP\0\x02\0\0\0");
        let name_offset = u32::from_le_bytes(challenge[16..20].try_into().unwrap()) as usize;
        assert_eq!(&challenge[name_offset..name_offset + 8], utf16("HOST"));
        let info_offset = u32::from_le_bytes(challenge[44..48].try_into().unwrap()) as usize;
        assert!(
            challenge[info_offset..]
                .windows(12)
                .any(|v| v == utf16("DOMAIN"))
        );
    }
    #[test]
    fn session_setup_rejects_out_of_bounds_security_buffer() {
        let mut request = header(&[], 1, 0, 0);
        request.extend([0; 24]);
        request[64..66].copy_from_slice(&25_u16.to_le_bytes());
        request[76..78].copy_from_slice(&65535_u16.to_le_bytes());
        request[78..80].copy_from_slice(&1_u16.to_le_bytes());
        assert!(
            session_setup(
                &SimSmbConfig::default(),
                &request,
                &mut None,
                &mut None,
                &mut None
            )
            .is_err()
        );
    }
}
