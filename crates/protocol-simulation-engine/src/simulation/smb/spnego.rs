//! 有界 SPNEGO 解包；NTLM 消息与机制列表签名分别处理。
use super::super::wire::take_tlv;
use anyhow::{Context, ensure};

/// 单次安全令牌中的已验证 ASN.1 边界。
pub(super) struct Token<'a> {
    pub ntlm: &'a [u8],
    pub mechanisms: Option<&'a [u8]>,
    pub mic: Option<&'a [u8]>,
    pub wrapped: bool,
}

/// 读取仅包含一个指定类型元素的包装。
fn single(input: &[u8], expected: u8) -> anyhow::Result<&[u8]> {
    let mut bytes = input;
    let (tag, value) = take_tlv(&mut bytes)?;
    ensure!(
        tag == expected && bytes.is_empty(),
        "invalid SPNEGO wrapper"
    );
    Ok(value)
}

/// 解析原始 NTLM 或 GSS-API/SPNEGO 令牌，不搜索嵌入的签名字节。
pub(super) fn parse(input: &[u8]) -> anyhow::Result<Token<'_>> {
    if input.starts_with(b"NTLMSSP\0") {
        return Ok(Token {
            ntlm: input,
            mechanisms: None,
            mic: None,
            wrapped: false,
        });
    }
    let mut bytes = input;
    let (mut tag, mut value) = take_tlv(&mut bytes)?;
    ensure!(bytes.is_empty(), "trailing SPNEGO data");
    if tag == 0x60 {
        let (oid, content) = take_tlv(&mut value)?;
        ensure!(
            oid == 6 && content == [0x2b, 6, 1, 5, 5, 2],
            "unsupported GSS mechanism"
        );
        let next = take_tlv(&mut value)?;
        ensure!(value.is_empty(), "trailing GSS token data");
        (tag, value) = next;
    }
    ensure!(matches!(tag, 0xa0 | 0xa1), "invalid SPNEGO token type");
    let initial = tag == 0xa0;
    let mut fields = single(value, 0x30)?;
    let mut ntlm = None;
    let mut mechanisms = None;
    let mut mic = None;
    let mut seen = 0_u8;
    while !fields.is_empty() {
        let (tag, value) = take_tlv(&mut fields)?;
        ensure!((0xa0..=0xa3).contains(&tag), "unsupported SPNEGO field");
        let bit = 1 << (tag - 0xa0);
        ensure!(seen & bit == 0, "duplicate SPNEGO field");
        seen |= bit;
        match tag {
            0xa0 if initial => {
                let mut oids = single(value, 0x30)?;
                let mut supported = false;
                while !oids.is_empty() {
                    let (tag, oid) = take_tlv(&mut oids)?;
                    ensure!(tag == 6, "invalid SPNEGO mechanism list");
                    supported |= oid == super::NTLM_OID;
                }
                ensure!(supported, "NTLM is not offered");
                mechanisms = Some(value);
            }
            0xa2 => ntlm = Some(single(value, 4)?),
            0xa3 => {
                let value = single(value, 4)?;
                ensure!(value.len() == 16, "invalid SPNEGO MIC length");
                mic = Some(value);
            }
            _ => {}
        }
    }
    let ntlm = ntlm.context("SPNEGO token has no NTLM message")?;
    ensure!(
        ntlm.starts_with(b"NTLMSSP\0"),
        "unexpected SPNEGO response mechanism"
    );
    Ok(Token {
        ntlm,
        mechanisms,
        mic,
        wrapped: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simulation::wire::tlv;

    #[test]
    fn extracts_ntlm_without_trailing_mechanism_mic() {
        let ntlm = b"NTLMSSP\0\x03\0\0\0";
        let fields = [tlv(0xa2, &tlv(4, ntlm)), tlv(0xa3, &tlv(4, &[7; 16]))].concat();
        let token = tlv(0xa1, &tlv(0x30, &fields));
        let parsed = parse(&token).unwrap();
        assert_eq!(parsed.ntlm, ntlm);
        assert_eq!(parsed.mic, Some([7; 16].as_slice()));
        assert!(parsed.wrapped);
        let duplicate = tlv(
            0xa1,
            &tlv(0x30, &[fields.clone(), tlv(0xa2, &tlv(4, ntlm))].concat()),
        );
        assert!(parse(&duplicate).is_err());
        assert!(parse(&[token, vec![0]].concat()).is_err());
    }

    #[test]
    fn rejects_embedded_ntlm_inside_an_unrelated_asn1_field() {
        let fake = tlv(
            0xa1,
            &tlv(0x30, &tlv(0xa0, &tlv(4, b"NTLMSSP\0\x01\0\0\0"))),
        );
        assert!(parse(&fake).is_err());
        for length in 0..fake.len() {
            assert!(parse(&fake[..length]).is_err());
        }
    }
}
