//! 仿真运行器通用数据结构与日志上报工具。

use protocol_simulation_common::{BoundEndpoint, SimulationRuntimeEvent};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::{error, warn};

const REPORT_QUEUE_CAPACITY: usize = 1_024;
const REPORT_CONCURRENCY: usize = 4;
const REPORT_ATTEMPTS: usize = 3;

static REPORTER: OnceLock<mpsc::Sender<QueuedLog>> = OnceLock::new();
static DROPPED_EVENTS: AtomicU64 = AtomicU64::new(0);

/// 仿真交互审计日志上报草稿。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimLogDraft {
    pub rule_id: String,
    pub node_id: String,
    pub client_ip: String,
    pub client_port: u16,
    pub server_port: u16,
    pub event_type: String, // 'connection', 'http_request', 'exploit_attempt'
    pub detail_summary: String,
    pub payload_hex: Option<String>,
}

#[derive(Clone)]
struct QueuedLog {
    draft: SimLogDraft,
    endpoint_id: Option<String>,
    authentication: Option<protocol_simulation_common::AuthenticationAudit>,
}

#[derive(Debug, Clone)]
struct ReporterContext {
    callback_url: String,
    callback_token: String,
    instance_id: String,
    endpoints: Vec<BoundEndpoint>,
}

/// TLS 以证书名称校验身份，连接地址由容器网络动态解析。
struct CallbackDns(String);

impl reqwest::dns::Resolve for CallbackDns {
    fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let service = self.0.clone();
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((service, 0)).await?;
            Ok(Box::new(addresses) as reqwest::dns::Addrs)
        })
    }
}

/// 回调只信任本实例的公开 CA，独立令牌不得发送到重定向目标。
pub(crate) fn initialize_reporter(
    config: &protocol_simulation_common::EngineLaunchConfig,
) -> anyhow::Result<()> {
    let mut url = reqwest::Url::parse(&config.callback_url)?;
    anyhow::ensure!(
        url.scheme() == "https" && !config.callback_token.is_empty(),
        "需要 HTTPS 回调与实例凭据"
    );
    let service = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("缺少回调服务名"))?
        .to_owned();
    url.set_host(Some(&config.callback_server_name))?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(
            config.callback_ca_pem.as_bytes(),
        )?)
        .dns_resolver(std::sync::Arc::new(CallbackDns(service)))
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let context = ReporterContext {
        callback_url: url.into(),
        callback_token: config.callback_token.clone(),
        instance_id: config.instance_id.clone(),
        endpoints: config.endpoints.clone(),
    };
    let (sender, receiver) = mpsc::channel(REPORT_QUEUE_CAPACITY);
    REPORTER
        .set(sender)
        .map_err(|_| anyhow::anyhow!("simulation audit reporter was already initialized"))?;
    tokio::spawn(run_reporter(client, context, receiver));
    Ok(())
}

/// 异步向控制端上报审计日志的辅助方法。
pub(super) fn report_sim_log_async(callback_url: String, draft: SimLogDraft) {
    queue_sim_log(callback_url, draft, None, None);
}

pub(super) fn report_sim_log_for_endpoint_async(
    callback_url: String,
    draft: SimLogDraft,
    endpoint_id: String,
) {
    queue_sim_log(callback_url, draft, Some(endpoint_id), None);
}

/// 上报完整认证材料，避免通过截断报文或摘要保存密码。
pub(super) fn report_authentication(
    callback_url: String,
    draft: SimLogDraft,
    authentication: protocol_simulation_common::AuthenticationAudit,
) {
    queue_sim_log(callback_url, draft, None, Some(authentication));
}

/// 对连接内的明文口令尝试进行结构化审计，普通日志不保存口令。
pub(super) struct PasswordAuthenticationReporter {
    callback_url: String,
    draft: SimLogDraft,
    session_id: String,
}

impl PasswordAuthenticationReporter {
    /// 创建连接级审计上下文。
    pub(super) fn new(callback_url: String, mut draft: SimLogDraft) -> Self {
        draft.event_type = "auth_attempt".into();
        draft.payload_hex = None;
        Self {
            callback_url,
            draft,
            session_id: uuid::Uuid::now_v7().to_string(),
        }
    }

    /// 保存协议实际提交的身份与口令，并记录本次判定结果。
    pub(super) fn record(
        &self,
        mechanism: &str,
        identity: Option<&str>,
        password: Option<&[u8]>,
        accepted: bool,
    ) {
        use protocol_simulation_common::{
            AuthenticationAudit, AuthenticationMaterial, AuthenticationOutcome,
        };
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
                identity: identity.map(str::to_string),
                outcome: if accepted {
                    AuthenticationOutcome::Accepted
                } else {
                    AuthenticationOutcome::Rejected
                },
                material: password.map(|value| AuthenticationMaterial::Password {
                    password_hex: encode_hex(value),
                }),
            },
        );
    }
}

fn queue_sim_log(
    _callback_url: String,
    draft: SimLogDraft,
    endpoint_id: Option<String>,
    authentication: Option<protocol_simulation_common::AuthenticationAudit>,
) {
    let Some(reporter) = REPORTER.get() else {
        return;
    };
    match reporter.try_send(QueuedLog {
        draft,
        endpoint_id,
        authentication,
    }) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            let dropped = DROPPED_EVENTS.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped == 1 || dropped.is_multiple_of(100) {
                warn!(
                    dropped_count = dropped,
                    "simulation audit report queue is full; dropping events"
                );
            }
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            error!("simulation audit reporter is unavailable");
        }
    }
}

/// 以固定并发度消费审计事件，避免为每条事件创建无界 HTTP 任务。
async fn run_reporter(
    client: reqwest::Client,
    context: ReporterContext,
    mut receiver: mpsc::Receiver<QueuedLog>,
) {
    let mut requests = JoinSet::new();

    loop {
        tokio::select! {
            result = requests.join_next(), if !requests.is_empty() => {
                if let Some(Err(error)) = result {
                    error!(error = %error, "simulation audit report task failed");
                }
            }
            queued = receiver.recv(), if requests.len() < REPORT_CONCURRENCY => {
                let Some(queued) = queued else {
                    break;
                };
                let client = client.clone();
                let context = context.clone();
                requests.spawn(async move {
                    let draft = queued.draft;
                    let endpoint_id = queued.endpoint_id.unwrap_or_else(|| context
                        .endpoints
                        .iter()
                        .find(|endpoint| endpoint.container_port == draft.server_port)
                        .map(|endpoint| endpoint.endpoint_id.clone())
                        .unwrap_or_else(|| "main".to_string()));
                    let mut metadata = BTreeMap::new();
                    if let Some(authentication) = queued.authentication {
                        match serde_json::to_value(authentication) {
                            Ok(value) => { metadata.insert("authentication".to_string(), value); }
                            Err(error) => {
                                error!(%error, "failed to serialize authentication audit");
                                return;
                            }
                        }
                    }
                    metadata.insert("ruleId".to_string(), Value::String(draft.rule_id));
                    metadata.insert("nodeId".to_string(), Value::String(draft.node_id));
                    metadata.insert(
                        "serverPort".to_string(),
                        Value::Number(draft.server_port.into()),
                    );
                    let event = SimulationRuntimeEvent {
                        schema_version: 1,
                        event_id: uuid::Uuid::now_v7().to_string(),
                        instance_id: context.instance_id,
                        endpoint_id,
                        event_type: draft.event_type,
                        summary: draft.detail_summary,
                        client_ip: draft.client_ip,
                        client_port: draft.client_port,
                        metadata,
                        payload_hex: draft.payload_hex,
                        timestamp: chrono::Utc::now().to_rfc3339(),
                    };
                    for attempt in 0..REPORT_ATTEMPTS {
                        let request = client.post(&context.callback_url).bearer_auth(&context.callback_token).json(&event);
                        match request.send().await {
                            Ok(response) if response.status().is_success() => break,
                            Ok(response) if response.status().is_client_error() => {
                                warn!(
                                    status = %response.status(),
                                    event_id = %event.event_id,
                                    "suite API rejected simulation audit log"
                                );
                                break;
                            }
                            Ok(response) if attempt + 1 == REPORT_ATTEMPTS => {
                                warn!(
                                    status = %response.status(),
                                    event_id = %event.event_id,
                                    "suite API did not accept simulation audit log after retries"
                                );
                            }
                            Err(error) if attempt + 1 == REPORT_ATTEMPTS => {
                                error!(
                                    error = %error,
                                    event_id = %event.event_id,
                                    "failed to report simulation audit log after retries"
                                );
                            }
                            Ok(_) | Err(_) => {
                                tokio::time::sleep(std::time::Duration::from_millis(
                                    100 * (1 << attempt),
                                ))
                                .await;
                            }
                        }
                    }
                });
            }
        }
    }

    while let Some(result) = requests.join_next().await {
        if let Err(error) = result {
            error!(error = %error, "simulation audit report task failed");
        }
    }
}

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
