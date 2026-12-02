//! SSH 加密认证与有限虚拟会话；不执行系统命令或开放转发。

use super::common::{SimLogDraft, encode_hex, report_authentication, report_sim_log_async};
use super::config::SimSshConfig;
use anyhow::Context;
use protocol_simulation_common::{
    AuthenticationAudit, AuthenticationMaterial, AuthenticationOutcome, AuthenticationPolicy,
};
use russh::server::{self, Auth, Handler, Session};
use russh::{Channel, ChannelId};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

/// 每个实例共享的身份与规则配置。
struct ContextData {
    rule_id: String,
    node_id: String,
    callback_url: String,
    port: u16,
    config: SimSshConfig,
}

/// 每个连接维护独立认证与通道输入状态。
struct Connection {
    context: Arc<ContextData>,
    peer: SocketAddr,
    session_id: String,
    username: String,
    inputs: HashMap<ChannelId, Vec<u8>>,
}

impl Connection {
    /// 生成不含凭据的审计摘要。
    fn draft(&self, event_type: &str, summary: String) -> SimLogDraft {
        SimLogDraft {
            rule_id: self.context.rule_id.clone(),
            node_id: self.context.node_id.clone(),
            client_ip: self.peer.ip().to_string(),
            client_port: self.peer.port(),
            server_port: self.context.port,
            event_type: event_type.into(),
            detail_summary: summary,
            payload_hex: None,
        }
    }

    /// 在解密后的认证回调中完整保存凭据与结果。
    fn authenticate(&mut self, user: &str, password: &[u8], mechanism: &str) -> Auth {
        if user.len() > 1024 || password.len() > 4096 {
            return Auth::reject();
        }
        let accepted = AuthenticationPolicy::MatchCredentials.accepts(
            self.context
                .config
                .credentials
                .as_deref()
                .unwrap_or_default(),
            Some(user),
            Some(password),
        );
        report_authentication(
            self.context.callback_url.clone(),
            self.draft(
                "auth_attempt",
                format!(
                    "SSH {mechanism} authentication {}",
                    if accepted { "accepted" } else { "rejected" }
                ),
            ),
            AuthenticationAudit {
                session_id: self.session_id.clone(),
                attempt_id: uuid::Uuid::now_v7().to_string(),
                mechanism: mechanism.into(),
                identity: Some(user.into()),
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
        if accepted {
            self.username = user.into();
            Auth::Accept
        } else {
            Auth::reject()
        }
    }

    /// 仅在内存中生成固定响应，禁止调用系统 shell。
    fn command(&self, command: &[u8]) -> (String, u32) {
        let command = String::from_utf8_lossy(command);
        report_sim_log_async(
            self.context.callback_url.clone(),
            self.draft(
                "command",
                format!(
                    "SSH virtual command: {}",
                    command.chars().take(256).collect::<String>()
                ),
            ),
        );
        match command.trim() {
            "whoami" => (format!("{}\r\n", self.username), 0),
            "pwd" => ("/home/admin\r\n".into(), 0),
            "id" => (
                "uid=1000(admin) gid=1000(admin) groups=1000(admin)\r\n".into(),
                0,
            ),
            "uname" => ("Linux\r\n".into(), 0),
            "uname -a" => ("Linux server 6.8.0 x86_64 GNU/Linux\r\n".into(), 0),
            "ls" | "ls -la" => ("documents  backups\r\n".into(), 0),
            "" => (String::new(), 0),
            _ => ("sh: command not found\r\n".into(), 127),
        }
    }
}

impl Handler for Connection {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(self.authenticate(user, password.as_bytes(), "password"))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("Password authentication"),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
            }),
            Some(mut response) => match response.next() {
                Some(password) => Ok(self.authenticate(user, &password, "keyboard_interactive")),
                None => Ok(Auth::reject()),
            },
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        key: server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        report_authentication(
            self.context.callback_url.clone(),
            self.draft(
                "auth_attempt",
                "SSH public key offered; authentication rejected".into(),
            ),
            AuthenticationAudit {
                session_id: self.session_id.clone(),
                attempt_id: uuid::Uuid::now_v7().to_string(),
                mechanism: "publickey".into(),
                identity: Some(user.chars().take(1024).collect()),
                outcome: AuthenticationOutcome::Rejected,
                material: Some(AuthenticationMaterial::PublicKey {
                    fingerprint: key
                        .public_key
                        .fingerprint(russh::keys::HashAlg::Sha256)
                        .to_string(),
                    signature_verified: false,
                }),
            },
        );
        Ok(Auth::reject())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.inputs.len() >= 4 {
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
        } else {
            self.inputs.insert(channel.id(), Vec::new());
            reply.accept().await;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _cols: u32,
        _rows: u32,
        _width: u32,
        _height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"Welcome to Linux\r\n$ ".to_vec())?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let (output, status) = self.command(data);
        session.data(channel, output.into_bytes())?;
        session.exit_status_request(channel, status)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        for byte in data {
            let input = self.inputs.entry(channel).or_default();
            if input.len() >= 4096 {
                session.close(channel)?;
                self.inputs.remove(&channel);
                return Ok(());
            }
            if *byte == b'\n' || *byte == b'\r' {
                let command = std::mem::take(input);
                if command == b"exit" {
                    session.eof(channel)?;
                    session.close(channel)?;
                    return Ok(());
                }
                let (output, _) = self.command(&command);
                session.data(channel, format!("{output}$ ").into_bytes())?;
            } else if matches!(byte, 8 | 127) {
                input.pop();
            } else {
                input.push(*byte);
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inputs.remove(&channel);
        Ok(())
    }
}

/// 使用部署端生成的实例密钥启动 SSH，并在关闭时取消所有连接。
#[allow(clippy::too_many_arguments)]
pub async fn start_ssh_simulation(
    rule_id: String,
    _rule_name: Option<String>,
    port: u16,
    callback_url: String,
    node_id: String,
    config: SimSshConfig,
    host_key: Option<String>,
    listener: crate::simulation::transport::TcpListener,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let key = russh::keys::PrivateKey::from_openssh(
        host_key.context("SSH instance host key is required")?,
    )
    .context("invalid SSH instance host key")?;
    let server_config = Arc::new(server::Config {
        server_id: russh::SshId::Standard(Cow::Owned(
            config
                .banner
                .clone()
                .unwrap_or_else(|| "SSH-2.0-OpenSSH_9.6".into()),
        )),
        keys: vec![key],
        inactivity_timeout: Some(Duration::from_secs(60)),
        auth_rejection_time: Duration::from_millis(250),
        max_auth_attempts: 6,
        ..Default::default()
    });
    let context = Arc::new(ContextData {
        rule_id,
        node_id,
        callback_url,
        port,
        config,
    });
    let mut connections = JoinSet::new();
    let (stop_connections, _) = tokio::sync::watch::channel(false);
    loop {
        tokio::select! {
            result = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = result { tracing::debug!(%error, "SSH connection task ended"); }
            }
            accepted = listener.accept(), if connections.len() < 128 => {
                let (stream, peer) = accepted.context("failed to accept SSH connection")?;
                let handler = Connection {
                    context: context.clone(), peer, session_id: uuid::Uuid::now_v7().to_string(),
                    username: String::new(), inputs: HashMap::new(),
                };
                let config = server_config.clone();
                let mut stopping = stop_connections.subscribe();
                connections.spawn(async move {
                    let result = async {
                        let mut session = tokio::select! {
                            result = tokio::time::timeout(Duration::from_secs(10), server::run_stream(config, stream, handler)) => {
                                match result {
                                    Ok(result) => result?,
                                    Err(_) => return Ok::<(), russh::Error>(()),
                                }
                            }
                            _ = stopping.changed() => return Ok(()),
                        };
                        let handle = session.handle();
                        tokio::select! {
                            result = &mut session => return result,
                            _ = stopping.changed() => {}
                            _ = tokio::time::sleep(Duration::from_secs(300)) => {}
                        }
                        handle.disconnect(russh::Disconnect::ByApplication, "Session closed".into(), "en".into()).await?;
                        session.await
                    }.await;
                    if let Err(error) = result { tracing::debug!(%peer, %error, "SSH connection ended"); }
                });
            }
            _ = &mut shutdown_rx => {
                let _ = stop_connections.send(true);
                if tokio::time::timeout(Duration::from_secs(2), async {
                    while connections.join_next().await.is_some() {}
                }).await.is_err() {
                    connections.abort_all();
                }
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_simulation_common::Credential;

    /// 测试客户端仅信任当前测试实例，生产客户端不采用此策略。
    struct Client;

    impl russh::client::Handler for Client {
        type Error = russh::Error;
        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn encrypted_password_authentication_and_virtual_exec_work() {
        let listener = crate::simulation::transport::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let key =
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap()
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .to_string();
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(start_ssh_simulation(
            "test".into(),
            None,
            address.port(),
            "http://127.0.0.1:1/events".into(),
            "local".into(),
            SimSshConfig {
                banner: None,
                credentials: Some(vec![Credential {
                    username: "admin".into(),
                    password: "secret".into(),
                }]),
            },
            Some(key),
            listener,
            stopped,
        ));
        let mut client =
            russh::client::connect(Arc::new(russh::client::Config::default()), address, Client)
                .await
                .unwrap();
        assert!(
            !client
                .authenticate_password("admin", "wrong")
                .await
                .unwrap()
                .success()
        );
        assert!(
            client
                .authenticate_password("admin", "secret")
                .await
                .unwrap()
                .success()
        );
        assert!(
            client
                .channel_open_direct_tcpip("127.0.0.1", 80, "127.0.0.1", 1234)
                .await
                .is_err()
        );
        let mut channel = client.channel_open_session().await.unwrap();
        channel.exec(true, "whoami").await.unwrap();
        let mut output = Vec::new();
        let mut status = None;
        while let Some(message) = channel.wait().await {
            match message {
                russh::ChannelMsg::Data { data } => output.extend_from_slice(&data),
                russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                _ => {}
            }
        }
        assert_eq!(output, b"admin\r\n");
        assert_eq!(status, Some(0));
        let mut interactive =
            russh::client::connect(Arc::new(russh::client::Config::default()), address, Client)
                .await
                .unwrap();
        assert!(matches!(
            interactive
                .authenticate_keyboard_interactive_start("admin", None)
                .await
                .unwrap(),
            russh::client::KeyboardInteractiveAuthResponse::InfoRequest { .. }
        ));
        assert!(matches!(
            interactive
                .authenticate_keyboard_interactive_respond(vec!["secret".into()])
                .await
                .unwrap(),
            russh::client::KeyboardInteractiveAuthResponse::Success
        ));
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
    }

    /// 使用独立的 OpenSSH 客户端验证密码认证及虚拟命令。
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires an installed OpenSSH client"]
    async fn openssh_client_authenticates_and_executes_virtual_command() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let askpass = directory.path().join("askpass");
        std::fs::write(&askpass, "#!/bin/sh\nprintf '%s\\n' secret\n").unwrap();
        std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = crate::simulation::transport::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let key =
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap()
                .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .to_string();
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(start_ssh_simulation(
            "test".into(),
            None,
            address.port(),
            "http://127.0.0.1:1/events".into(),
            "local".into(),
            SimSshConfig {
                banner: None,
                credentials: Some(vec![Credential {
                    username: "admin".into(),
                    password: "secret".into(),
                }]),
            },
            Some(key),
            listener,
            stopped,
        ));
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new("ssh")
                .env("SSH_ASKPASS", askpass)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", ":0")
                .args([
                    "-F",
                    "/dev/null",
                    "-T",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "-o",
                    "PreferredAuthentications=password",
                    "-o",
                    "NumberOfPasswordPrompts=1",
                    "-o",
                    "ConnectTimeout=5",
                    "-p",
                ])
                .arg(address.port().to_string())
                .args(["admin@127.0.0.1", "whoami"])
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"admin\r\n");
    }
}
