//! 邮件协议仿真运行器通用结构与行协议工具。

use super::common::{SimLogDraft, encode_hex, report_authentication, report_sim_log_async};
pub use super::config::{MailCredential, MailCustomResponse, MailMessage};
use crate::simulation::transport::{OwnedReadHalf, OwnedWriteHalf};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use protocol_simulation_common::{
    AuthenticationAudit, AuthenticationMaterial, AuthenticationOutcome,
};
use tokio::io::{AsyncWriteExt, BufReader};

/// 按 CRLF 行协议读取一行输入。
pub(super) async fn read_line(
    reader: &mut BufReader<OwnedReadHalf>,
) -> anyhow::Result<Option<String>> {
    super::wire::read_line(reader).await
}

/// 写入一行 CRLF 响应。
pub(super) async fn write_line(
    writer: &mut OwnedWriteHalf,
    line: impl AsRef<str>,
) -> anyhow::Result<()> {
    writer.write_all(line.as_ref().as_bytes()).await?;
    writer.write_all(b"\r\n").await?;
    Ok(())
}

/// 写入多行已带协议格式的响应。
pub(super) async fn write_raw(
    writer: &mut OwnedWriteHalf,
    value: impl AsRef<str>,
) -> anyhow::Result<()> {
    writer.write_all(value.as_ref().as_bytes()).await?;
    Ok(())
}

/// 校验明文用户名密码。
pub(super) fn credentials_match(
    credentials: &[MailCredential],
    username: &str,
    password: &str,
) -> bool {
    credentials
        .iter()
        .any(|item| item.username == username && item.password == password)
}

/// 解码 AUTH PLAIN 载荷。
pub(super) fn decode_auth_plain(value: &str) -> Option<(String, String)> {
    let decoded = STANDARD.decode(value.trim()).ok()?;
    let mut parts = decoded.split(|byte| *byte == 0);
    let authzid = parts.next()?;
    let username = String::from_utf8(parts.next()?.to_vec()).ok()?;
    let password = String::from_utf8(parts.next()?.to_vec()).ok()?;
    if parts.next().is_some() || (!authzid.is_empty() && authzid != username.as_bytes()) {
        return None;
    }
    Some((username, password))
}

/// 解码 AUTH LOGIN 单段用户名或密码。
pub(super) fn decode_base64_text(value: &str) -> Option<String> {
    String::from_utf8(STANDARD.decode(value.trim()).ok()?).ok()
}

/// 按命令和参数内容匹配自定义响应。
pub(super) fn custom_response(
    responses: Option<&[MailCustomResponse]>,
    command: &str,
    command_text: &str,
    default_event_type: &str,
) -> Option<(String, String)> {
    let lowered = command_text.to_ascii_lowercase();
    for response in responses? {
        if !response.command.eq_ignore_ascii_case(command) {
            continue;
        }
        let args_match = response
            .args_contains
            .as_ref()
            .map(|items| {
                items
                    .iter()
                    .all(|item| lowered.contains(&item.to_ascii_lowercase()))
            })
            .unwrap_or(true);
        if args_match {
            return Some((
                response.response.clone(),
                response
                    .event_type
                    .clone()
                    .unwrap_or_else(|| default_event_type.to_string()),
            ));
        }
    }
    None
}

/// 生成 RFC 822 风格邮件内容。
pub(super) fn rfc822_message(message: &MailMessage) -> String {
    let mut headers = vec![
        format!("From: {}", message.from),
        format!("To: {}", message.to.join(", ")),
        format!("Subject: {}", message.subject),
    ];
    if let Some(date) = &message.date {
        headers.push(format!("Date: {}", date));
    }
    headers.push("MIME-Version: 1.0".to_string());
    headers.push("Content-Type: text/plain; charset=utf-8".to_string());
    format!("{}\r\n\r\n{}\r\n", headers.join("\r\n"), message.body)
}

/// IMAP flags 响应格式。
pub(super) fn imap_flags(message: &MailMessage) -> String {
    let flags = message.flags.as_deref().unwrap_or(&[]);
    if flags.is_empty() {
        "()".to_string()
    } else {
        format!("({})", flags.join(" "))
    }
}

/// 上报邮件协议连接日志。
pub(super) fn report_mail_connection(
    callback_url: &str,
    rule_id: &str,
    node_id: &str,
    client_ip: &str,
    client_port: u16,
    server_port: u16,
    protocol: &str,
) {
    report_sim_log_async(
        callback_url.to_string(),
        SimLogDraft {
            rule_id: rule_id.to_string(),
            node_id: node_id.to_string(),
            client_ip: client_ip.to_string(),
            client_port,
            server_port,
            event_type: "connection".to_string(),
            detail_summary: format!("{} client connected", protocol),
            payload_hex: None,
        },
    );
}

/// 上报邮件协议命令日志。
#[allow(clippy::too_many_arguments)]
pub(super) fn report_mail_command(
    callback_url: &str,
    rule_id: &str,
    node_id: &str,
    client_ip: &str,
    client_port: u16,
    server_port: u16,
    event_type: &str,
    summary: String,
    command_line: &str,
) {
    report_sim_log_async(
        callback_url.to_string(),
        SimLogDraft {
            rule_id: rule_id.to_string(),
            node_id: node_id.to_string(),
            client_ip: client_ip.to_string(),
            client_port,
            server_port,
            event_type: event_type.to_string(),
            detail_summary: summary,
            payload_hex: Some(super::common::encode_hex(command_line.as_bytes())),
        },
    );
}

/// 将同一物理连接的认证尝试关联起来，密码仅保存在专用材料字段。
pub(super) struct MailAuthentication {
    callback_url: String,
    draft: SimLogDraft,
    session_id: String,
}

impl MailAuthentication {
    /// 记录连接上下文；TLS 升级仍使用相同连接标识。
    pub(super) fn new(callback_url: String, draft: SimLogDraft) -> Self {
        Self {
            callback_url,
            draft,
            session_id: uuid::Uuid::now_v7().to_string(),
        }
    }

    /// 对完整凭据独立判定，不继承上一次认证结果。
    pub(super) fn verify(
        &self,
        credentials: &[MailCredential],
        mechanism: &str,
        supplied: Option<(String, String)>,
    ) -> bool {
        let accepted = supplied
            .as_ref()
            .is_some_and(|(username, password)| credentials_match(credentials, username, password));
        let mut draft = self.draft.clone();
        draft.detail_summary = format!(
            "{} authentication {}",
            mechanism,
            if accepted { "accepted" } else { "rejected" }
        );
        report_authentication(
            self.callback_url.clone(),
            draft,
            AuthenticationAudit {
                session_id: self.session_id.clone(),
                attempt_id: uuid::Uuid::now_v7().to_string(),
                mechanism: mechanism.to_string(),
                identity: supplied.as_ref().map(|(username, _)| username.clone()),
                outcome: if accepted {
                    AuthenticationOutcome::Accepted
                } else {
                    AuthenticationOutcome::Rejected
                },
                material: supplied.map(|(_, password)| AuthenticationMaterial::Password {
                    password_hex: encode_hex(password.as_bytes()),
                }),
            },
        );
        accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_rejects_extra_fields_and_foreign_authorization_identity() {
        for value in [b"\0user\0pass\0extra".as_slice(), b"admin\0user\0pass"] {
            assert!(decode_auth_plain(&STANDARD.encode(value)).is_none());
        }
        for value in [b"\0user\0pass".as_slice(), b"user\0user\0pass"] {
            assert_eq!(
                decode_auth_plain(&STANDARD.encode(value)),
                Some(("user".into(), "pass".into()))
            );
        }
        assert!(decode_auth_plain("not base64!").is_none());
    }
}
