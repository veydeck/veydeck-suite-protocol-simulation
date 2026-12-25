//! HTTP 响应头在规则保存与引擎启动时共用同一套解析和校验规则。

use crate::SimHttpConfig;
use http::{HeaderMap, HeaderName, HeaderValue, header::SERVER};
use serde::de::Error as _;
use serde_json::Error;
use std::collections::BTreeMap;

/// 保留路由顺序，只存储各路由的差异，避免重复持有全局配置。
#[derive(Debug)]
pub struct HttpResponseHeaders {
    pub global: HeaderMap,
    pub routes: Vec<HeaderMap>,
}

/// 同一层的名称不区分大小写，禁止接管服务标识和传输层字段。
fn parse_headers(
    fields: Option<&BTreeMap<String, String>>,
    scope: &str,
) -> Result<HeaderMap, Error> {
    let mut headers = HeaderMap::new();
    if fields.is_some_and(|fields| fields.len() > 128) {
        return Err(Error::custom(format!("{scope}: at most 128 headers")));
    }
    for (key, value) in fields.into_iter().flatten() {
        let name = HeaderName::from_bytes(key.as_bytes())
            .map_err(|_| Error::custom(format!("{scope}: invalid header name")))?;
        match name.as_str() {
            "server" => {
                return Err(Error::custom(format!(
                    "{scope}: use server_header for Server"
                )));
            }
            "content-length" | "transfer-encoding" | "connection" | "keep-alive"
            | "proxy-connection" | "te" | "trailer" | "upgrade" => {
                return Err(Error::custom(format!("{scope}: reserved header {key}")));
            }
            _ => {}
        }
        if headers.contains_key(&name) {
            return Err(Error::custom(format!("{scope}: duplicate header {key}")));
        }
        let invalid = || Error::custom(format!("{scope}: invalid value for {key}"));
        if value.chars().any(char::is_control) {
            return Err(invalid());
        }
        let value = HeaderValue::from_str(value).map_err(|_| invalid())?;
        headers.insert(name, value);
    }
    Ok(headers)
}

impl SimHttpConfig {
    /// 启动前解析字段，避免每个请求重复解析或静默丢弃无效值。
    pub fn response_headers(&self) -> Result<HttpResponseHeaders, Error> {
        let mut global = parse_headers(self.headers.as_ref(), "headers")?;
        let server = self.server_header.as_deref().unwrap_or("nginx/1.24.0");
        global.insert(
            SERVER,
            HeaderValue::from_str(server).map_err(|_| Error::custom("invalid server_header"))?,
        );
        let routes = self
            .exploit_paths
            .iter()
            .flatten()
            .enumerate()
            .map(|(index, route)| {
                parse_headers(
                    route.response_headers.as_ref(),
                    &format!("exploit_paths[{index}].response_headers"),
                )
            })
            .collect::<Result<_, _>>()?;
        Ok(HttpResponseHeaders { global, routes })
    }
}

#[cfg(test)]
mod tests {
    use crate::{ProtocolId, validate_behavior};
    use serde_json::json;

    /// 两层都要拒绝非法字段、保留字段和同层大小写冲突。
    #[test]
    fn validates_both_layers() {
        for fields in [
            json!({"": "x"}),
            json!({"Bad Name": "x"}),
            json!({"X:Bad": "x"}),
            json!({"X-Test": "secret\r\nInjected: x"}),
            json!({"X-Test": "secret\u{7f}"}),
            json!({"X-Test": "1", "x-TEST": "2"}),
            json!({"X-Test": 1}),
            json!([]),
            json!({"SERVER": "other"}),
            json!({"Content-Length": "1"}),
            json!({"transfer-Encoding": "chunked"}),
            json!({"Connection": "close"}),
            json!({"Keep-Alive":"x"}),
            json!({"Proxy-Connection":"x"}),
            json!({"TE":"x"}),
            json!({"Trailer":"x"}),
            json!({"Upgrade":"x"}),
        ] {
            for config in [
                json!({"headers":fields}),
                json!({"exploit_paths":[{"path":"/","response_status":200,"response_body":"","response_headers":fields}]}),
            ] {
                let error = validate_behavior(ProtocolId::Http, config).unwrap_err();
                assert!(!error.to_string().contains("secret"));
            }
        }
    }

    /// 数量上限分别作用于全局和各路由，避免单个配置耗尽响应头容器。
    #[test]
    fn bounds_each_header_group_independently() {
        let mut fields = (0..128)
            .map(|i| (format!("X-Field-{i}"), "value"))
            .collect::<std::collections::BTreeMap<_, _>>();
        let config = json!({"headers": &fields, "exploit_paths": [{
            "path":"/", "response_status":200, "response_body":"", "response_headers": &fields
        }]});
        validate_behavior(ProtocolId::Http, config).unwrap();
        fields.insert("X-Extra".into(), "value");
        let error = validate_behavior(
            ProtocolId::Http,
            json!({"exploit_paths":[{
                "path":"/", "response_status":200, "response_body":"", "response_headers": fields
            }]}),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exploit_paths[0].response_headers")
        );
    }

    /// 跨层同名合法，保存时保留用户输入的拼写与空值。
    #[test]
    fn preserves_header_maps() {
        let value = json!({"headers":{"X-Tag":"default"},"exploit_paths":[{
            "path":"/","response_status":200,"response_body":"","response_headers":{"x-tag":""}
        }]});
        let saved = validate_behavior(ProtocolId::Http, value.clone()).unwrap();
        assert_eq!(saved["headers"], value["headers"]);
        assert_eq!(saved["exploit_paths"][0]["response_headers"]["x-tag"], "");
    }
}
