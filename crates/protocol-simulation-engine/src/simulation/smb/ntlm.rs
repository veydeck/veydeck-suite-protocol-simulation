//! NTLMv2 凭据证明校验；不将挑战响应误当作明文密码。
use anyhow::{Context, ensure};
use hmac::{Hmac, Mac};
use md4::{Digest, Md4};
use md5::Md5;
use protocol_simulation_common::Credential;
use rc4::{KeyInit, Rc4, StreamCipher, consts::U16};
use subtle::ConstantTimeEq;

/// 完整解析的认证材料，不派生调试输出以避免泄露响应。
pub(super) struct Authentication {
    pub username: String,
    pub domain: String,
    pub response: Vec<u8>,
    message: Vec<u8>,
    encrypted_key: Vec<u8>,
    mic_offset: Option<usize>,
}

/// 解码认证消息中的有界安全缓冲区。
fn field(message: &[u8], position: usize) -> anyhow::Result<&[u8]> {
    let header = message
        .get(position..position + 8)
        .context("truncated NTLM security buffer")?;
    let length = u16::from_le_bytes(header[..2].try_into()?) as usize;
    let capacity = u16::from_le_bytes(header[2..4].try_into()?) as usize;
    let offset = u32::from_le_bytes(header[4..8].try_into()?) as usize;
    ensure!(
        length <= capacity && (length == 0 || offset >= 64),
        "invalid NTLM security buffer"
    );
    message
        .get(offset..offset.checked_add(length).context("NTLM offset overflow")?)
        .context("truncated NTLM payload")
}

/// 将线上的 UTF-16LE 身份转换为字符串，不替换非法编码。
fn identity(bytes: &[u8]) -> anyhow::Result<String> {
    ensure!(
        bytes.len() <= 2048 && bytes.len().is_multiple_of(2),
        "invalid NTLM identity length"
    );
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|value| u16::from_le_bytes([value[0], value[1]]))
        .collect();
    let value = String::from_utf16(&units)?;
    ensure!(
        !value.chars().any(char::is_control),
        "invalid NTLM identity"
    );
    Ok(value)
}

/// 严格解析 Unicode NTLMv2 Type 3、MIC 和密钥交换字段，拒绝 NTLMv1。
pub(super) fn parse(message: &[u8]) -> anyhow::Result<Authentication> {
    ensure!(
        message.len() >= 64 && message.starts_with(b"NTLMSSP\0\x03\0\0\0"),
        "invalid NTLM authenticate message"
    );
    let flags = u32::from_le_bytes(message[60..64].try_into()?);
    ensure!(flags & 1 != 0, "unsupported NTLM authenticate flags");
    let encrypted_key = field(message, 52)?.to_vec();
    ensure!(
        if flags & 0x40000000 != 0 {
            encrypted_key.len() == 16
        } else {
            encrypted_key.is_empty()
        },
        "invalid NTLM exchanged session key"
    );
    let mut mic_required = false;
    let response = field(message, 20)?.to_vec();
    ensure!(
        response.len() >= 48 && response.len() <= 8192,
        "invalid NTLMv2 response length"
    );
    ensure!(
        response[16..24] == [1, 1, 0, 0, 0, 0, 0, 0] && response[40..44] == [0; 4],
        "invalid NTLMv2 client challenge"
    );
    // 验证 AV_PAIR 边界，保留后续 MIC 校验所需的标志语义。
    let mut offset = 44;
    loop {
        let header = response
            .get(offset..offset + 4)
            .context("truncated NTLM AV pair")?;
        let kind = u16::from_le_bytes(header[..2].try_into()?);
        let length = u16::from_le_bytes(header[2..4].try_into()?) as usize;
        offset += 4;
        let value = response
            .get(offset..offset + length)
            .context("truncated NTLM AV value")?;
        offset += length;
        if kind == 0 {
            ensure!(
                length == 0
                    && (offset == response.len() || response.get(offset..) == Some(&[0; 4])),
                "invalid NTLM AV terminator"
            );
            break;
        }
        if kind == 6 {
            ensure!(length == 4, "invalid NTLM AV flags");
            mic_required |= u32::from_le_bytes(value.try_into()?) & 2 != 0;
        }
    }
    let mic_offset = if mic_required {
        let offset = if flags & 0x02000000 != 0 { 72 } else { 64 };
        ensure!(message.len() >= offset + 16, "truncated NTLM MIC");
        for field_offset in [12, 20, 28, 36, 44, 52] {
            let length =
                u16::from_le_bytes(message[field_offset..field_offset + 2].try_into()?) as usize;
            let start = u32::from_le_bytes(message[field_offset + 4..field_offset + 8].try_into()?)
                as usize;
            ensure!(
                length == 0 || start >= offset + 16,
                "NTLM payload overlaps MIC"
            );
        }
        Some(offset)
    } else {
        None
    };
    Ok(Authentication {
        username: identity(field(message, 36)?)?,
        domain: identity(field(message, 28)?)?,
        response,
        message: message.to_vec(),
        encrypted_key,
        mic_offset,
    })
}

/// 执行 NTLM 要求的 HMAC-MD5，不用于其他协议。
fn hmac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac =
        <Hmac<Md5> as Mac>::new_from_slice(key).expect("HMAC accepts arbitrary key lengths");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// 从密码和线上身份生成 NTOWFv2。
fn response_key(password: &str, username: &str, domain: &str) -> [u8; 16] {
    let hash = Md4::digest(super::utf16(password));
    hmac(
        &hash,
        &super::utf16(&format!("{}{}", username.to_uppercase(), domain)),
    )
}

impl Authentication {
    /// 必须先验证 NTProofStr；身份匹配本身不能证明客户端知道密码。
    pub(super) fn verify(
        &self,
        credentials: &[Credential],
        domain: &str,
        challenge: &[u8; 8],
    ) -> Option<[u8; 16]> {
        let candidate = credentials
            .iter()
            .find(|item| item.username.eq_ignore_ascii_case(&self.username));
        let password = candidate
            .map(|item| item.password.as_str())
            .unwrap_or("unknown-account-dummy-password");
        let key = response_key(password, &self.username, &self.domain);
        let input = [challenge.as_slice(), &self.response[16..]].concat();
        let expected = hmac(&key, &input);
        let proof_matches: bool = expected.as_slice().ct_eq(&self.response[..16]).into();
        (proof_matches && candidate.is_some() && self.domain.eq_ignore_ascii_case(domain))
            .then(|| hmac(&key, &self.response[..16]))
    }
    /// 为单次 SPNEGO 机制列表生成扩展会话安全签名，序号从零开始。
    pub(super) fn mechanism_signature(
        &self,
        key: &[u8; 16],
        mechanisms: &[u8],
        outgoing: bool,
    ) -> Option<[u8; 16]> {
        let flags = u32::from_le_bytes(self.message.get(60..64)?.try_into().ok()?);
        if flags & 0x80010 != 0x80010 {
            return None;
        }
        let direction = if outgoing {
            "server-to-client"
        } else {
            "client-to-server"
        };
        let signing = Md5::digest(
            [
                key.as_slice(),
                format!("session key to {direction} signing key magic constant\0").as_bytes(),
            ]
            .concat(),
        );
        let checksum = hmac(&signing, &[&[0; 4], mechanisms].concat());
        let mut signature = [0; 16];
        signature[0] = 1;
        signature[4..12].copy_from_slice(&checksum[..8]);
        if flags & 0x40000000 != 0 {
            let length = if flags & 0x20000000 != 0 {
                16
            } else if flags & 0x80000000 != 0 {
                7
            } else {
                5
            };
            let sealing: [u8; 16] = Md5::digest(
                [
                    &key[..length],
                    format!("session key to {direction} sealing key magic constant\0").as_bytes(),
                ]
                .concat(),
            )
            .into();
            Rc4::<U16>::new(&sealing.into()).apply_keystream(&mut signature[4..12]);
        }
        Some(signature)
    }

    /// 校验握手完整性后才导出会话密钥；不得跳过口令证明校验。
    pub(super) fn establish(
        &self,
        credentials: &[Credential],
        domain: &str,
        negotiate: &[u8],
        challenge_message: &[u8],
    ) -> Option<[u8; 16]> {
        let challenge: &[u8; 8] = challenge_message.get(24..32)?.try_into().ok()?;
        let mut key = self.verify(credentials, domain, challenge)?;
        if !self.encrypted_key.is_empty() {
            let mut exported: [u8; 16] = self.encrypted_key.as_slice().try_into().ok()?;
            Rc4::<U16>::new(&key.into()).apply_keystream(&mut exported);
            key = exported;
        }
        if let Some(offset) = self.mic_offset {
            let mut message = self.message.clone();
            let supplied: [u8; 16] = message.get(offset..offset + 16)?.try_into().ok()?;
            message[offset..offset + 16].fill(0);
            let expected = hmac(&key, &[negotiate, challenge_message, &message].concat());
            if !bool::from(expected.ct_eq(&supplied)) {
                return None;
            }
        }
        Some(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticate_rejects_truncated_and_out_of_bounds_security_buffers() {
        let mut message = vec![0; 64];
        message[..12].copy_from_slice(b"NTLMSSP\0\x03\0\0\0");
        message[60..64].copy_from_slice(&1_u32.to_le_bytes());
        for length in 0..64 {
            assert!(parse(&message[..length]).is_err());
        }
        message[20..24].copy_from_slice(&[48, 0, 48, 0]);
        message[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&message).is_err());
        message[60..64].copy_from_slice(&0x40000001_u32.to_le_bytes());
        assert!(parse(&message).is_err());
    }

    #[test]
    fn ntowfv2_matches_published_user_domain_password_vector() {
        assert_eq!(
            super::super::encode_hex(&response_key("Password", "User", "Domain")),
            "0c868a403bfd7a93a3001ef22ef02e3f"
        );
    }
    #[test]
    fn proof_rejects_wrong_password_identity_and_replayed_challenge() {
        let challenge = [0x42; 8];
        let mut auth = Authentication {
            username: "User".into(),
            domain: "Domain".into(),
            response: vec![0; 48],
            message: Vec::new(),
            encrypted_key: Vec::new(),
            mic_offset: None,
        };
        let key = response_key("Password", "User", "Domain");
        let proof = hmac(&key, &[challenge.as_slice(), &auth.response[16..]].concat());
        auth.response[..16].copy_from_slice(&proof);
        let accounts = [Credential {
            username: "User".into(),
            password: "Password".into(),
        }];
        assert!(auth.verify(&accounts, "Domain", &challenge).is_some());
        assert!(auth.verify(&accounts, "Domain", &[0x43; 8]).is_none());
        assert!(auth.verify(&[], "Domain", &challenge).is_none());
        let wrong = [Credential {
            username: "User".into(),
            password: "wrong".into(),
        }];
        assert!(auth.verify(&wrong, "Domain", &challenge).is_none());
        assert!(auth.verify(&accounts, "Other", &challenge).is_none());
        auth.response[0] ^= 1;
        assert!(auth.verify(&accounts, "Domain", &challenge).is_none());
    }
}
