//! 跨协议认证策略与结构化审计契约。

use serde::{Deserialize, Serialize};

/// 协议认证策略；匿名访问不接受带错误凭据的登录。
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationPolicy {
    Anonymous,
    RejectAll,
    MatchCredentials,
}

/// 一次认证的结果；协议协商不等于认证成功。
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationOutcome {
    Accepted,
    Rejected,
}

/// 原始认证材料，按协议实际提供的材料分类。
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthenticationMaterial {
    Password {
        password_hex: String,
    },
    ChallengeResponse {
        challenge_hex: String,
        response_hex: String,
    },
    ScramTranscript {
        client_first: String,
        server_first: String,
        client_final: String,
        server_final: Option<String>,
    },
    PublicKey {
        fingerprint: String,
        signature_verified: bool,
    },
}

/// 关联连接与认证尝试的事件，不将密码写入摘要或调试输出。
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationAudit {
    pub session_id: String,
    pub attempt_id: String,
    pub mechanism: String,
    pub identity: Option<String>,
    pub outcome: AuthenticationOutcome,
    pub material: Option<AuthenticationMaterial>,
}

impl AuthenticationPolicy {
    /// 校验已有协议解析出的身份和原始密码，保留二进制密码语义。
    pub fn accepts(
        self,
        credentials: &[crate::Credential],
        identity: Option<&str>,
        password: Option<&[u8]>,
    ) -> bool {
        match self {
            Self::RejectAll => false,
            Self::Anonymous if identity.is_none() && password.is_none() => true,
            Self::Anonymous | Self::MatchCredentials => credentials.iter().any(|credential| {
                Some(credential.username.as_str()) == identity
                    && Some(credential.password.as_bytes()) == password
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_does_not_bypass_invalid_supplied_credentials() {
        let accounts = [crate::Credential {
            username: "sensor".into(),
            password: "secret".into(),
        }];
        assert!(AuthenticationPolicy::Anonymous.accepts(&accounts, None, None));
        assert!(!AuthenticationPolicy::Anonymous.accepts(&accounts, Some("sensor"), Some(b"bad")));
        assert!(AuthenticationPolicy::MatchCredentials.accepts(
            &accounts,
            Some("sensor"),
            Some(b"secret"),
        ));
        assert!(!AuthenticationPolicy::RejectAll.accepts(
            &accounts,
            Some("sensor"),
            Some(b"secret"),
        ));
        assert!(!AuthenticationPolicy::MatchCredentials.accepts(&accounts, None, None));
    }
}
