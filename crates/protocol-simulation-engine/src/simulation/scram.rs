//! 有界 SCRAM-SHA-256 服务端状态机；密码原语由 ring 提供。

use anyhow::{Context, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use protocol_simulation_common::AuthenticationMaterial;
use ring::{digest, hmac, pbkdf2};
use std::borrow::Cow;
use std::num::NonZeroU32;
use subtle::ConstantTimeEq;

/// 一次认证独占的挑战与派生密钥，不输出调试信息。
pub(crate) struct Scram {
    client_first: String,
    client_first_bare: String,
    gs2_header: String,
    server_first: String,
    nonce: String,
    stored_key: [u8; 32],
    server_key: [u8; 32],
    known_user: bool,
}

/// 带完整会话材料的认证结果，不包含明文密码。
pub(crate) struct ScramResult {
    pub accepted: bool,
    pub server_final: String,
    pub material: AuthenticationMaterial,
}

/// 解码 SASL 用户名，不改写参与证明计算的原始文本。
pub(crate) fn username(first: &str) -> anyhow::Result<String> {
    let (_, bare) = first.split_once(",,").context("invalid SCRAM GS2 header")?;
    let name = bare
        .split(',')
        .next()
        .context("missing SCRAM username")?
        .strip_prefix("n=")
        .context("missing SCRAM username")?;
    let mut decoded = String::new();
    let mut remaining = name;
    while let Some(index) = remaining.find('=') {
        decoded.push_str(&remaining[..index]);
        remaining = &remaining[index..];
        if let Some(rest) = remaining.strip_prefix("=2C") {
            decoded.push(',');
            remaining = rest;
        } else if let Some(rest) = remaining.strip_prefix("=3D") {
            decoded.push('=');
            remaining = rest;
        } else {
            anyhow::bail!("invalid SCRAM username escape");
        }
    }
    decoded.push_str(remaining);
    Ok(decoded)
}

/// 使用 SHA-256 HMAC 计算固定长度输出。
fn mac(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .try_into()
        .expect("SHA-256 HMAC has a fixed length")
}

impl Scram {
    /// 接受不带通道绑定的首次消息；未知用户仍执行等量派生工作。
    pub fn start(first: &str, password: Option<&str>) -> anyhow::Result<Self> {
        ensure!(
            first.len() <= 1024 && !first.chars().any(char::is_control),
            "SCRAM first message is invalid or too large"
        );
        let fields = first.split(',').collect::<Vec<_>>();
        ensure!(
            fields.len() == 4 && matches!(fields[0], "n" | "y") && fields[1].is_empty(),
            "unsupported SCRAM GS2 header"
        );
        let _ = username(first)?;
        let client_nonce = fields[3]
            .strip_prefix("r=")
            .context("SCRAM client nonce is missing")?;
        ensure!(
            !client_nonce.is_empty()
                && client_nonce.len() <= 512
                && client_nonce
                    .bytes()
                    .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b','),
            "invalid SCRAM client nonce"
        );
        let salt: [u8; 16] = rand::random();
        let nonce = format!(
            "{}{}",
            client_nonce,
            STANDARD.encode(rand::random::<[u8; 24]>())
        );
        let server_first = format!("r={},s={},i=4096", nonce, STANDARD.encode(salt));
        let known_user = password.is_some();
        let fake = STANDARD.encode(rand::random::<[u8; 32]>());
        let password = password.unwrap_or(&fake);
        let normalized = stringprep::saslprep(password).unwrap_or(Cow::Borrowed(password));
        let mut salted_password = [0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(4096).expect("iteration count is nonzero"),
            &salt,
            normalized.as_bytes(),
            &mut salted_password,
        );
        let client_key = mac(&salted_password, b"Client Key");
        let stored_key = digest::digest(&digest::SHA256, &client_key)
            .as_ref()
            .try_into()
            .expect("SHA-256 has a fixed length");
        let server_key = mac(&salted_password, b"Server Key");
        Ok(Self {
            client_first: first.into(),
            client_first_bare: fields[2..].join(","),
            gs2_header: format!("{},,", fields[0]),
            server_first,
            nonce,
            stored_key,
            server_key,
            known_user,
        })
    }

    /// 返回包含随机盐与服务端 nonce 的挑战。
    pub fn server_first(&self) -> &str {
        &self.server_first
    }

    /// 校验通道标志、完整 nonce 和客户端证明，拒绝重放。
    pub fn finish(self, final_message: &str) -> anyhow::Result<ScramResult> {
        ensure!(
            final_message.len() <= 2048,
            "SCRAM final message is too large"
        );
        let fields = final_message.split(',').collect::<Vec<_>>();
        ensure!(fields.len() == 3, "invalid SCRAM final message");
        let binding = fields[0]
            .strip_prefix("c=")
            .context("missing SCRAM channel binding")?;
        let nonce = fields[1]
            .strip_prefix("r=")
            .context("missing SCRAM nonce")?;
        let proof = fields[2]
            .strip_prefix("p=")
            .context("missing SCRAM proof")?;
        let proof: [u8; 32] = STANDARD
            .decode(proof)
            .context("invalid SCRAM proof encoding")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid SCRAM proof length"))?;
        let without_proof = fields[..2].join(",");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, self.server_first, without_proof
        );
        let signature = mac(&self.stored_key, auth_message.as_bytes());
        let client_key = std::array::from_fn::<u8, 32, _>(|index| proof[index] ^ signature[index]);
        let recovered = digest::digest(&digest::SHA256, &client_key);
        let accepted = self.known_user
            && nonce == self.nonce
            && binding == STANDARD.encode(self.gs2_header.as_bytes())
            && bool::from(recovered.as_ref().ct_eq(&self.stored_key));
        let server_final = if accepted {
            format!(
                "v={}",
                STANDARD.encode(mac(&self.server_key, auth_message.as_bytes()))
            )
        } else {
            "e=invalid-proof".into()
        };
        Ok(ScramResult {
            accepted,
            material: AuthenticationMaterial::ScramTranscript {
                client_first: self.client_first,
                server_first: self.server_first,
                client_final: final_message.into(),
                server_final: accepted.then(|| server_final.clone()),
            },
            server_final,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_messages_are_rejected_without_panics() {
        for first in [
            "",
            "n",
            "n,",
            "n,,",
            "n,,n=user,r=",
            "p=tls-exporter,,n=user,r=nonce",
            "n,a=admin,n=user,r=nonce",
            "n,,n=user,r=nonce,m=extension",
        ] {
            assert!(Scram::start(first, Some("secret")).is_err());
        }
        for final_message in [
            "",
            "c=biws",
            "c=biws,r=nonce",
            "c=biws,r=nonce,p=bad",
            "c=biws,r=nonce,p=AAAA,extra=value",
        ] {
            let state = Scram::start("n,,n=user,r=client", Some("secret")).unwrap();
            assert!(state.finish(final_message).is_err());
        }
    }

    #[test]
    fn challenges_are_unique_and_wrong_nonce_never_authenticates() {
        let first = Scram::start("n,,n=user,r=client", Some("secret")).unwrap();
        let second = Scram::start("n,,n=user,r=client", Some("secret")).unwrap();
        assert_ne!(first.server_first(), second.server_first());
        let final_message = format!("c=biws,r=old-nonce,p={}", STANDARD.encode([0; 32]));
        let result = first.finish(&final_message).unwrap();
        assert!(!result.accepted);
        match result.material {
            AuthenticationMaterial::ScramTranscript {
                client_first,
                client_final,
                server_final,
                ..
            } => {
                assert_eq!(client_first, "n,,n=user,r=client");
                assert_eq!(client_final, final_message);
                assert!(server_final.is_none());
            }
            _ => panic!("expected SCRAM transcript"),
        }
    }

    #[test]
    fn usernames_are_unescaped_without_changing_the_authentication_message() {
        assert_eq!(username("n,,n=a=2Cb=3Dc,r=nonce").unwrap(), "a,b=c");
        assert!(username("n,,n=a=XX,r=nonce").is_err());
    }
}
