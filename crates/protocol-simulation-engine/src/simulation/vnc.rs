//! 标准 RFB 协商、VNC Auth 与静态虚拟画面。

use super::common::{SimLogDraft, encode_hex, report_authentication, report_sim_log_async};
use super::config::SimVncConfig;
use crate::simulation::transport::{TcpListener, TcpStream};
use anyhow::Context as _;
use des::cipher::{BlockCipherEncrypt, KeyInit};
use protocol_simulation_common::{
    AuthenticationAudit, AuthenticationMaterial, AuthenticationOutcome,
};
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

struct Context {
    rule_id: String,
    callback_url: String,
    node_id: String,
    port: u16,
    protocol_version: String,
    security_types: Vec<u8>,
    password: Option<String>,
}

fn normalize_config(config: SimVncConfig) -> anyhow::Result<(String, Vec<u8>)> {
    let version = config.protocol_version.unwrap_or_else(|| "3.8".to_string());
    if !matches!(version.as_str(), "3.3" | "3.7" | "3.8") {
        anyhow::bail!("VNC protocol_version must be 3.3, 3.7, or 3.8");
    }
    let names = config
        .security_types
        .unwrap_or_else(|| vec!["none".to_string()]);
    let mut types = Vec::new();
    for name in names {
        let value = match name.trim().to_ascii_lowercase().as_str() {
            "none" => 1,
            "vnc_auth" | "vnc-auth" => 2,
            _ => anyhow::bail!("unsupported VNC security type: {name}"),
        };
        if !types.contains(&value) {
            types.push(value);
        }
    }
    if types.contains(&2) {
        anyhow::ensure!(
            config
                .password
                .as_deref()
                .is_some_and(|password| !password.is_empty()
                    && password.len() <= 8
                    && password.is_ascii()),
            "VNC authentication requires a password of 1 to 8 ASCII bytes"
        );
    }
    if types.is_empty() {
        anyhow::bail!("VNC security_types cannot be empty");
    }
    Ok((version, types))
}

fn banner(version: &str) -> String {
    let minor = match version {
        "3.3" => "003",
        "3.7" => "007",
        _ => "008",
    };
    format!("RFB 003.{minor}\n")
}

/// 按 RFC 6143 勘误反转密码位序，独立加密两个挑战块。
fn challenge_response(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    let mut key = [0_u8; 8];
    for (target, byte) in key.iter_mut().zip(password.bytes()) {
        *target = byte.reverse_bits();
    }
    let cipher = des::Des::new_from_slice(&key).expect("DES key has a fixed length");
    let mut response = *challenge;
    for bytes in response.as_chunks_mut::<8>().0 {
        let mut block = des::cipher::Block::<des::Des>::default();
        block.copy_from_slice(bytes);
        cipher.encrypt_block(&mut block);
        bytes.copy_from_slice(&block);
    }
    response
}

/// 在有限画布上处理客户端输入，仅返回黑色静态像素，不连接真实桌面。
async fn virtual_desktop(
    ctx: &Context,
    stream: &mut TcpStream,
    peer: SocketAddr,
) -> anyhow::Result<()> {
    const WIDTH: u16 = 320;
    const HEIGHT: u16 = 200;
    let _shared = stream.read_u8().await?;
    let name = b"Linux desktop";
    let mut initialization = Vec::new();
    initialization.extend_from_slice(&WIDTH.to_be_bytes());
    initialization.extend_from_slice(&HEIGHT.to_be_bytes());
    initialization.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    initialization.extend_from_slice(&(name.len() as u32).to_be_bytes());
    initialization.extend_from_slice(name);
    stream.write_all(&initialization).await?;
    let mut bytes_per_pixel = 4;
    loop {
        let kind = match stream.read_u8().await {
            Ok(kind) => kind,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        match kind {
            0 => {
                let mut format = [0_u8; 19];
                stream.read_exact(&mut format).await?;
                anyhow::ensure!(
                    matches!(format[3], 8 | 16 | 32) && format[6] == 1,
                    "unsupported VNC pixel format"
                );
                bytes_per_pixel = usize::from(format[3]) / 8;
            }
            2 => {
                let _padding = stream.read_u8().await?;
                let count = usize::from(stream.read_u16().await?);
                anyhow::ensure!(count <= 256, "too many VNC encodings");
                let mut encodings = vec![0; count * 4];
                stream.read_exact(&mut encodings).await?;
            }
            3 => {
                let mut request = [0_u8; 9];
                stream.read_exact(&mut request).await?;
                let x = u16::from_be_bytes([request[1], request[2]]);
                let y = u16::from_be_bytes([request[3], request[4]]);
                let width =
                    u16::from_be_bytes([request[5], request[6]]).min(WIDTH.saturating_sub(x));
                let height =
                    u16::from_be_bytes([request[7], request[8]]).min(HEIGHT.saturating_sub(y));
                if width == 0 || height == 0 {
                    stream.write_all(&[0, 0, 0, 0]).await?;
                    continue;
                }
                let mut update = vec![0, 0, 0, 1];
                for value in [x, y, width, height] {
                    update.extend_from_slice(&value.to_be_bytes());
                }
                update.extend_from_slice(&0_i32.to_be_bytes());
                update.resize(
                    update.len() + usize::from(width) * usize::from(height) * bytes_per_pixel,
                    0,
                );
                stream.write_all(&update).await?;
            }
            4 | 5 => {
                let mut input = vec![0; if kind == 4 { 7 } else { 5 }];
                stream.read_exact(&mut input).await?;
                report_sim_log_async(
                    ctx.callback_url.clone(),
                    SimLogDraft {
                        rule_id: ctx.rule_id.clone(),
                        node_id: ctx.node_id.clone(),
                        client_ip: peer.ip().to_string(),
                        client_port: peer.port(),
                        server_port: ctx.port,
                        event_type: "vnc_input".into(),
                        detail_summary: if kind == 4 {
                            "VNC key event"
                        } else {
                            "VNC pointer event"
                        }
                        .into(),
                        payload_hex: Some(encode_hex(&input)),
                    },
                );
            }
            6 => {
                let mut padding = [0; 3];
                stream.read_exact(&mut padding).await?;
                let length = usize::try_from(stream.read_u32().await?)?;
                anyhow::ensure!(length <= 4096, "VNC clipboard exceeds size limit");
                let mut clipboard = vec![0; length];
                stream.read_exact(&mut clipboard).await?;
            }
            _ => anyhow::bail!("unsupported VNC client message"),
        }
    }
}

async fn handle(ctx: Arc<Context>, mut stream: TcpStream, peer: SocketAddr) -> anyhow::Result<()> {
    stream
        .write_all(banner(&ctx.protocol_version).as_bytes())
        .await?;
    report_sim_log_async(
        ctx.callback_url.clone(),
        SimLogDraft {
            rule_id: ctx.rule_id.clone(),
            node_id: ctx.node_id.clone(),
            client_ip: peer.ip().to_string(),
            client_port: peer.port(),
            server_port: ctx.port,
            event_type: "vnc_handshake".to_string(),
            detail_summary: format!("VNC RFB {} handshake probe", ctx.protocol_version),
            payload_hex: None,
        },
    );
    let mut client_banner = [0_u8; 12];
    stream
        .read_exact(&mut client_banner)
        .await
        .context("failed to read VNC client protocol version")?;
    if !client_banner.starts_with(b"RFB ") || client_banner[11] != b'\n' {
        anyhow::bail!("invalid VNC client protocol version");
    }

    let client_version = match &client_banner {
        b"RFB 003.003\n" => "3.3",
        b"RFB 003.007\n" => "3.7",
        b"RFB 003.008\n" => "3.8",
        _ => anyhow::bail!("unsupported VNC client protocol version"),
    };
    let version = std::cmp::min(ctx.protocol_version.as_str(), client_version);
    let selected = if version == "3.3" {
        stream
            .write_all(&u32::from(ctx.security_types[0]).to_be_bytes())
            .await?;
        ctx.security_types[0]
    } else {
        stream
            .write_u8(u8::try_from(ctx.security_types.len())?)
            .await?;
        stream.write_all(&ctx.security_types).await?;
        let selected = stream.read_u8().await?;
        if !ctx.security_types.contains(&selected) {
            anyhow::bail!("client selected an unadvertised VNC security type");
        }
        selected
    };
    match selected {
        1 => {
            if version == "3.8" {
                stream.write_all(&0_u32.to_be_bytes()).await?;
            }
        }
        2 => {
            let challenge: [u8; 16] = rand::random();
            stream.write_all(&challenge).await?;
            let mut response = [0_u8; 16];
            stream.read_exact(&mut response).await?;
            let accepted = ctx.password.as_deref().is_some_and(|password| {
                bool::from(challenge_response(password, &challenge).ct_eq(&response))
            });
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
                        "VNC authentication {}",
                        if accepted { "accepted" } else { "rejected" }
                    ),
                    payload_hex: None,
                },
                AuthenticationAudit {
                    session_id: uuid::Uuid::now_v7().to_string(),
                    attempt_id: uuid::Uuid::now_v7().to_string(),
                    mechanism: "vnc_auth".into(),
                    identity: None,
                    outcome: if accepted {
                        AuthenticationOutcome::Accepted
                    } else {
                        AuthenticationOutcome::Rejected
                    },
                    material: Some(AuthenticationMaterial::ChallengeResponse {
                        challenge_hex: encode_hex(&challenge),
                        response_hex: encode_hex(&response),
                    }),
                },
            );
            stream
                .write_all(&u32::from(!accepted).to_be_bytes())
                .await?;
            if !accepted && version == "3.8" {
                let reason = b"Authentication failed";
                stream
                    .write_all(&u32::try_from(reason.len())?.to_be_bytes())
                    .await?;
                stream.write_all(reason).await?;
            }
            if !accepted {
                return Ok(());
            }
        }
        _ => unreachable!("security types are validated"),
    }

    virtual_desktop(&ctx, &mut stream, peer).await
}

#[allow(clippy::too_many_arguments)]
pub async fn start_vnc_simulation(
    rule_id: String,
    rule_name: Option<String>,
    port: u16,
    callback_url: String,
    node_id: String,
    config: SimVncConfig,
    listener: TcpListener,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let password = config.password.clone();
    let (protocol_version, security_types) = normalize_config(config)?;
    tracing::info!(rule = %rule_name.unwrap_or_default(), port, "VNC simulation started");
    let ctx = Arc::new(Context {
        rule_id,
        callback_url,
        node_id,
        port,
        protocol_version,
        security_types,
        password,
    });
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if connections.len() < 128 => {
                let (stream, peer) = accepted.context("failed to accept VNC connection")?;
                let ctx = Arc::clone(&ctx);
                connections.spawn(async move {
                    match tokio::time::timeout(std::time::Duration::from_secs(30), handle(ctx, stream, peer)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => tracing::debug!(%peer, %error, "VNC connection ended with error"),
                        Err(_) => tracing::debug!(%peer, "VNC connection timed out"),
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

    #[test]
    fn builds_standard_rfb_banners() {
        assert_eq!(banner("3.3"), "RFB 003.003\n");
        assert_eq!(banner("3.8"), "RFB 003.008\n");
    }

    #[test]
    fn accepts_only_supported_security_types() {
        let (_, types) = normalize_config(SimVncConfig {
            protocol_version: Some("3.8".to_string()),
            security_types: Some(vec!["none".to_string(), "vnc_auth".to_string()]),
            password: Some("secret".into()),
        })
        .unwrap();
        assert_eq!(types, [1, 2]);
    }

    #[test]
    fn des_response_matches_independent_openssl_fixture() {
        let challenge = std::array::from_fn(|i| i as u8);
        assert_eq!(
            encode_hex(&challenge_response("password", &challenge)),
            "b866924125c8eebb9debc1db61c538e2",
        );
    }

    #[tokio::test]
    async fn authentication_and_framebuffer_work_for_all_supported_versions() {
        for version in ["3.3", "3.7", "3.8"] {
            for valid in [false, true] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let context = Arc::new(Context {
                    rule_id: "test".into(),
                    callback_url: "http://127.0.0.1:1/events".into(),
                    node_id: "local".into(),
                    port: address.port(),
                    protocol_version: version.into(),
                    security_types: vec![2],
                    password: Some("password".into()),
                });
                let server = tokio::spawn(async move {
                    let (stream, peer) = listener.accept().await.unwrap();
                    handle(context, stream, peer).await
                });
                let mut client = TcpStream::connect(address).await.unwrap();
                let mut greeting = [0; 12];
                client.read_exact(&mut greeting).await.unwrap();
                client.write_all(&greeting).await.unwrap();
                if version == "3.3" {
                    assert_eq!(client.read_u32().await.unwrap(), 2);
                } else {
                    assert_eq!(client.read_u8().await.unwrap(), 1);
                    assert_eq!(client.read_u8().await.unwrap(), 2);
                    client.write_u8(2).await.unwrap();
                }
                let mut challenge = [0; 16];
                client.read_exact(&mut challenge).await.unwrap();
                client
                    .write_all(&challenge_response(
                        if valid { "password" } else { "wrong" },
                        &challenge,
                    ))
                    .await
                    .unwrap();
                assert_eq!(client.read_u32().await.unwrap(), u32::from(!valid));
                if valid {
                    client.write_u8(1).await.unwrap();
                    let mut initialization = [0; 24];
                    client.read_exact(&mut initialization).await.unwrap();
                    assert_eq!(&initialization[..4], &[1, 64, 0, 200]);
                    let size = u32::from_be_bytes(initialization[20..24].try_into().unwrap());
                    let mut name = vec![0; size as usize];
                    client.read_exact(&mut name).await.unwrap();
                    assert_eq!(name, b"Linux desktop");
                    client
                        .write_all(&[3, 0, 0, 0, 0, 0, 0, 1, 0, 1])
                        .await
                        .unwrap();
                    let mut update = [0; 20];
                    client.read_exact(&mut update).await.unwrap();
                    assert_eq!(&update[..4], &[0, 0, 0, 1]);
                    assert_eq!(&update[8..12], &[0, 1, 0, 1]);
                    drop(client);
                } else if version == "3.8" {
                    let size = client.read_u32().await.unwrap();
                    let mut reason = vec![0; size as usize];
                    client.read_exact(&mut reason).await.unwrap();
                    assert_eq!(reason, b"Authentication failed");
                }
                server.await.unwrap().unwrap();
            }
        }
    }
}
