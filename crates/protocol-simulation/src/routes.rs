use super::AppState;
use super::agent::{
    AgentApiError, StartWorkloadRequest, WorkloadPort, WorkloadResources, WorkloadTransport,
};
use super::db;
use super::models::{
    ApiEnvelope, AuditLogPage, CaptureStatus, CreateRuleRequest, DeployInstanceRequest,
    ErrorEnvelope, EventRequest, Instance,
};
use super::pcap;
use super::rule_package;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use protocol_simulation_common::{
    BoundEndpoint, EngineLaunchConfig, ProtocolId, TransportProtocol, protocol_descriptor,
    protocol_descriptors, validate_behavior,
};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use uuid::Uuid;
use veydeck_suite_runtime::{
    OperationEvent, OperationImpact, OperationOutcome, OperationTarget, ParameterValue,
};

type ApiResult<T> = Result<T, ApiError>;

const RULE_PACKAGE_EXTENSION: &str = ".vprp";
const CAPTURE_SAVE_FAILED: &str = "app.simulation.forensic.messages.saveFailed";

/// 生成协议仿真动态工作负载的可读名称主体。
///
/// 名称由主端点宿主机端口、规则编号和协议仿真业务实例 ID 末 6 位组成；
/// Agent 在创建动态容器时统一添加 `veydeck-` 前缀。
fn simulation_workload_name(rule_id: &str, host_port: u16, instance_id: &str) -> String {
    let rule_identifier = rule_id
        .strip_prefix("sim-rule-")
        .or_else(|| rule_id.strip_prefix("rule-"))
        .unwrap_or(rule_id);
    let compact_instance_id = instance_id
        .chars()
        .filter(|value| value.is_ascii_alphanumeric())
        .collect::<String>();
    let short_instance_id = compact_instance_id
        .get(compact_instance_id.len().saturating_sub(6)..)
        .unwrap_or(compact_instance_id.as_str());
    format!("{host_port}-{rule_identifier}-{short_instance_id}")
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
    message_key: Option<String>,
    cause: Option<anyhow::Error>,
}

/// 与删除、卸载共用实例锁。租约到期后即使 Agent 异常退出也不会永久阻止清理。
async fn ensure_not_importing(state: &AppState, id: &str) -> ApiResult<()> {
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM instances WHERE id=? AND pcap_import_until>unixepoch())",
    )
    .bind(id)
    .fetch_one(&state.db)
    .await
    .map_err(anyhow::Error::from)?;
    if busy {
        return Err(ApiError::conflict("Capture import in progress"));
    }
    Ok(())
}

/// 只有 Agent 的受信入口能注入任务头。读取前再次核对成品和租约，拒绝旧实例的迟到请求。
async fn artifact_access(
    State(state): State<Arc<AppState>>,
    Path(artifact): Path<String>,
    method: axum::http::Method,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let task = headers
        .get("x-veydeck-import-task")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| ApiError::not_found("Unknown capture"))?
        .to_string();
    let missing = || ApiError::not_found("Capture unavailable");
    let id: String = sqlx::query_scalar(
        "SELECT id FROM instances WHERE pcap_artifact_id=? AND pcap_status='ready'",
    )
    .bind(&artifact)
    .fetch_optional(&state.db)
    .await
    .map_err(anyhow::Error::from)?
    .ok_or_else(missing)?;
    let _guard = state.instance_lifecycle_locks.lock(&id).await;
    if method == axum::http::Method::DELETE {
        sqlx::query(
            "UPDATE instances SET pcap_import_task=NULL,pcap_import_until=NULL
             WHERE pcap_artifact_id=? AND pcap_import_task=?",
        )
        .bind(&artifact)
        .bind(&task)
        .execute(&state.db)
        .await
        .map_err(anyhow::Error::from)?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let row = db::get_instance(&state.db, &id)
        .await?
        .filter(|row| {
            row.pcap_artifact_id.as_ref() == Some(&artifact) && row.pcap_status == "ready"
        })
        .ok_or_else(missing)?;
    let path = pcap::capture_file_path(
        &state.config.data_dir,
        row.pcap_file_path.as_deref().ok_or_else(missing)?,
    )?;
    let file = tokio::fs::File::open(path).await.map_err(|_| missing())?;
    let size = file.metadata().await.map_err(|_| missing())?.len();
    if Some(size as i64) != row.pcap_file_size {
        return Err(missing());
    }
    if method == axum::http::Method::POST {
        let claimed = sqlx::query(
            "UPDATE instances SET pcap_import_task=?,pcap_import_until=unixepoch()+90
             WHERE pcap_artifact_id=? AND (
                pcap_import_task IS NULL OR pcap_import_task=? OR pcap_import_until<=unixepoch()
             )",
        )
        .bind(&task)
        .bind(&artifact)
        .bind(&task)
        .execute(&state.db)
        .await
        .map_err(anyhow::Error::from)?;
        if claimed.rows_affected() != 1 {
            return Err(ApiError::conflict("Capture import in progress"));
        }
        return Ok((
            [
                ("x-veydeck-capture-size", size.to_string()),
                ("x-veydeck-capture-name", capture_download_name(&row)),
            ],
            StatusCode::OK,
        )
            .into_response());
    }
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM instances
          WHERE pcap_artifact_id=? AND pcap_import_task=? AND pcap_import_until>unixepoch())",
    )
    .bind(&artifact)
    .bind(&task)
    .fetch_one(&state.db)
    .await
    .map_err(anyhow::Error::from)?;
    if !held {
        return Err(missing());
    }
    Ok((
        [
            ("content-length", size.to_string()),
            ("cache-control", "no-store".to_owned()),
        ],
        axum::body::Body::from_stream(tokio_util::io::ReaderStream::with_capacity(
            file,
            pcap::BUFFER_BYTES,
        )),
    )
        .into_response())
}
/// 组装协议仿真 API、内部回调端点和前端静态资源路由。
pub fn router(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/api/capabilities", get(get_capabilities))
        .route("/api/rules", get(list_rules).post(create_rule))
        .route("/api/rules/{id}", delete(delete_rule))
        .route("/api/rule-package/current", get(get_current_rule_package))
        .route("/api/rule-package/import", post(import_rule_package))
        .route(
            "/api/pcap-artifacts/{artifact}",
            post(artifact_access)
                .get(artifact_access)
                .delete(artifact_access),
        )
        .route("/api/instances", get(list_instances))
        .route("/api/instances/pcap/status", get(list_capture_statuses))
        .route("/api/instances/deploy", post(deploy_instance))
        .route("/api/instances/{id}/undeploy", post(undeploy_instance))
        .route("/api/instances/{id}/pcap/start", post(start_pcap))
        .route("/api/instances/{id}/pcap/stop", post(stop_pcap))
        .route("/api/instances/{id}/pcap", delete(delete_pcap))
        .route("/api/instances/{id}/pcap/download", post(download_pcap))
        .route("/api/instances/{id}/audit-logs", get(list_instance_logs))
        .route("/internal/events", post(record_event))
        .layer(DefaultBodyLimit::max(25 * 1024 * 1024));

    let frontend = ServeDir::new(&state.config.frontend_dir)
        .not_found_service(ServeFile::new(state.config.frontend_dir.join("index.html")));

    Router::new()
        .merge(api)
        .fallback_service(frontend)
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": true, "service": "protocol-simulation" }))
}

/// 返回协议描述、端点定义和前端功能开关。
async fn get_capabilities() -> Json<ApiEnvelope<serde_json::Value>> {
    Json(ApiEnvelope {
        success: true,
        data: serde_json::json!({
            "schemaVersion": 1,
            "protocols": protocol_descriptors(),
            "features": {
                "multiEndpoint": true,
                "wholeWorkloadCapture": true,
                "guidedRuleEditor": true,
                "advancedJsonEditor": true
            }
        }),
    })
}

/// 列出当前规则包和用户创建的全部仿真规则。
async fn list_rules(State(state): State<Arc<AppState>>) -> ApiResult<impl IntoResponse> {
    let rules = db::list_rules(&state.db).await?;
    Ok(Json(ApiEnvelope {
        success: true,
        data: rules,
    }))
}

/// 校验协议行为并创建用户自定义仿真规则。
async fn create_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateRuleRequest>,
) -> ApiResult<impl IntoResponse> {
    let operation_context = operation_context(&headers);
    let protocol = parse_protocol(&payload.protocol)?;
    if payload.name.trim().is_empty() {
        return Err(ApiError::bad_request("rule name is required"));
    }
    let id = format!("rule-{}", Uuid::now_v7());
    let behavior = payload
        .config_json
        .get("behavior")
        .cloned()
        .unwrap_or_else(|| payload.config_json.clone());
    let behavior = validate_behavior(protocol, behavior)
        .map_err(|error| ApiError::bad_request(format!("invalid protocol behavior: {error}")))?;
    let config_json = serde_json::to_string_pretty(&serde_json::json!({"behavior": behavior}))
        .map_err(|err| ApiError::bad_request(format!("invalid config JSON: {err}")))?;
    let rule = db::insert_rule(
        &state.db,
        &id,
        payload.name.trim(),
        &payload.protocol,
        payload.default_port,
        &config_json,
    )
    .await?;
    emit_operation_event(
        &state,
        operation_event(
            "rule_created",
            "创建仿真规则",
            "Create simulation rule",
            "simulation_rule",
            &rule.id,
            (OperationOutcome::Success, OperationImpact::Info),
            operation_context.as_deref(),
        ),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(ApiEnvelope {
            success: true,
            data: rule,
        }),
    ))
}

/// 删除指定仿真规则并记录操作审计事件。
async fn delete_rule(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let operation_context = operation_context(&headers);
    let deleted = db::delete_rule(&state.db, &id).await?;
    if !deleted {
        return Err(ApiError::not_found("rule not found"));
    }
    emit_operation_event(
        &state,
        operation_event(
            "rule_deleted",
            "删除仿真规则",
            "Delete simulation rule",
            "simulation_rule",
            &id,
            (OperationOutcome::Success, OperationImpact::Warning),
            operation_context.as_deref(),
        ),
    )
    .await;
    Ok(Json(ApiEnvelope {
        success: true,
        data: serde_json::json!({ "deleted": true }),
    }))
}

/// 返回当前已导入规则包的版本和规则统计信息。
async fn get_current_rule_package(
    State(state): State<Arc<AppState>>,
) -> ApiResult<impl IntoResponse> {
    let package = db::get_current_rule_package(&state.db).await?;
    Ok(Json(ApiEnvelope {
        success: true,
        data: package,
    }))
}

/// 解析并导入签名规则包，同时校验平台最低版本与规则协议。
async fn import_rule_package(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> ApiResult<impl IntoResponse> {
    let operation_context = operation_context(&headers);
    let mut archive = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|err| ApiError::bad_request(format!("invalid multipart request: {err}")))?
    {
        if matches!(field.name(), Some("archive" | "file")) {
            let file_name = field.file_name().unwrap_or_default().to_ascii_lowercase();
            if !file_name.ends_with(RULE_PACKAGE_EXTENSION) {
                return Err(ApiError::bad_request("rule package must be .vprp"));
            }
            archive =
                Some(field.bytes().await.map_err(|err| {
                    ApiError::bad_request(format!("failed to read upload: {err}"))
                })?);
            break;
        }
    }

    let Some(archive) = archive else {
        return Err(ApiError::bad_request("rule package file is required"));
    };
    let package = rule_package::parse_rule_package(&archive)
        .map_err(|err| ApiError::bad_request(format!("invalid rule package: {err}")))?;
    let platform_version = state.agent.platform_version().await?;
    let minimum_version = semver::Version::parse(&package.min_veydeck_version)
        .map_err(|error| ApiError::bad_request(format!("invalid minVeydeckVersion: {error}")))?;
    if platform_version < minimum_version {
        return Err(ApiError::bad_request(format!(
            "rule package requires Veydeck {minimum_version} or newer; current version is {platform_version}"
        )));
    }
    for rule in &package.rules {
        parse_protocol(&rule.protocol)?;
    }
    let summary = db::import_rule_package(&state.db, &package).await?;
    emit_operation_event(
        &state,
        operation_event_builder(
            "rule_package_imported",
            "导入规则包",
            "Import rule package",
            "rule_package",
            &summary.package_id,
            (OperationOutcome::Success, OperationImpact::Warning),
            operation_context.as_deref(),
        )
        .parameter(
            "ruleCount",
            ParameterValue::Number(summary.rule_count as f64),
        )
        .build()
        .expect("static operation event must be valid"),
    )
    .await;
    Ok(Json(ApiEnvelope {
        success: true,
        data: summary,
    }))
}

/// 在与 Agent 对账后返回全部协议仿真实例。
async fn list_instances(State(state): State<Arc<AppState>>) -> ApiResult<impl IntoResponse> {
    let instances = reconcile_instances_with_agent(&state).await?;
    Ok(Json(ApiEnvelope {
        success: true,
        data: instances,
    }))
}

/// 抓包轮询只读套件数据库，不触发 Agent 工作负载核对。
async fn list_capture_statuses(
    State(state): State<Arc<AppState>>,
) -> ApiResult<Json<ApiEnvelope<Vec<CaptureStatus>>>> {
    Ok(Json(ApiEnvelope {
        success: true,
        data: db::list_capture_statuses(&state.db).await?,
    }))
}

/// 校验规则端点、原子预留宿主机端口，并通过 Agent 部署仿真工作负载。
///
/// 数据库实例先进入 `deploying`；Agent 成功后记录 `workloadId` 并转为 `running`，
/// 端口冲突时删除预留记录，其他启动错误则保留为可诊断的 `error` 实例。
async fn deploy_instance(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<DeployInstanceRequest>,
) -> ApiResult<impl IntoResponse> {
    let operation_context = operation_context(&headers);
    let Some(rule) = db::get_rule(&state.db, &payload.rule_id).await? else {
        return Err(ApiError::not_found("rule not found"));
    };
    let protocol = parse_protocol(&rule.protocol)?;
    let descriptor = protocol_descriptor(protocol);
    let mut requested = HashMap::new();
    for binding in payload.endpoint_bindings {
        if binding.host_port == 0 {
            return Err(ApiError::bad_request(
                "endpoint host port must be between 1 and 65535",
            ));
        }
        if requested
            .insert(binding.endpoint_id.clone(), binding.host_port)
            .is_some()
        {
            return Err(ApiError::bad_request(format!(
                "duplicate endpoint binding: {}",
                binding.endpoint_id
            )));
        }
    }
    let known = descriptor
        .endpoints
        .iter()
        .map(|endpoint| endpoint.id.as_str())
        .collect::<HashSet<_>>();
    if let Some(unknown) = requested.keys().find(|id| !known.contains(id.as_str())) {
        return Err(ApiError::bad_request(format!(
            "unknown endpoint binding: {unknown}"
        )));
    }
    let endpoints = descriptor
        .endpoints
        .iter()
        .filter_map(|endpoint| {
            requested
                .get(&endpoint.id)
                .map(|host_port| super::models::InstanceEndpoint {
                    instance_id: String::new(),
                    endpoint_id: endpoint.id.clone(),
                    transport: endpoint.transport.as_str().to_string(),
                    host_port: i64::from(*host_port),
                    container_port: i64::from(endpoint.container_port),
                })
        })
        .collect::<Vec<_>>();
    if let Some(missing) = descriptor
        .endpoints
        .iter()
        .find(|endpoint| endpoint.required && !requested.contains_key(&endpoint.id))
    {
        return Err(ApiError::bad_request(format!(
            "required endpoint binding is missing: {}",
            missing.id
        )));
    }
    let now = chrono::Utc::now().to_rfc3339();
    let instance_id = format!("sim-{}", Uuid::now_v7());
    let callback_token = Uuid::now_v7().to_string();
    let mut instance = Instance {
        id: instance_id.clone(),
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        protocol: rule.protocol.clone(),
        endpoints: endpoints
            .into_iter()
            .map(|mut endpoint| {
                endpoint.instance_id.clone_from(&instance_id);
                endpoint
            })
            .collect(),
        callback_token: callback_token.clone(),
        status: "deploying".to_string(),
        workload_id: None,
        error_message: None,
        pcap_status: "idle".to_string(),
        pcap_start_time: None,
        pcap_duration_seconds: pcap::DEFAULT_DURATION,
        pcap_size_limited: false,
        pcap_capture_id: None,
        pcap_file_path: None,
        pcap_artifact_id: None,
        pcap_file_size: None,
        pcap_completed_at: None,
        created_at: now.clone(),
        updated_at: now,
    };
    let ssh_host_key = if protocol == ProtocolId::Ssh {
        Some(
            ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)
                .map_err(|error| {
                    ApiError::from(anyhow::anyhow!("failed to generate SSH host key: {error}"))
                })?
                .to_openssh(ssh_key::LineEnding::LF)
                .map_err(|error| {
                    ApiError::from(anyhow::anyhow!("failed to encode SSH host key: {error}"))
                })?
                .to_string(),
        )
    } else {
        None
    };
    let tls_identity = if requested.contains_key("tls")
        || matches!(
            protocol,
            ProtocolId::Smtp
                | ProtocolId::Pop3
                | ProtocolId::Imap
                | ProtocolId::Ftp
                | ProtocolId::Ldap
                | ProtocolId::Postgresql
                | ProtocolId::Mysql
        ) {
        let generated = rcgen::generate_simple_self_signed(vec![
            "localhost".into(),
            "127.0.0.1".into(),
            "veydeck.local".into(),
            instance_id.clone(),
        ])
        .map_err(|error| {
            ApiError::from(anyhow::anyhow!("failed to generate TLS identity: {error}"))
        })?;
        Some(protocol_simulation_common::TlsIdentity {
            certificate_pem: generated.cert.pem(),
            private_key_pem: generated.signing_key.serialize_pem(),
        })
    } else {
        None
    };
    if !db::insert_instance_if_port_available(&state.db, &instance).await? {
        return Err(ApiError::conflict(
            "one or more endpoint bindings are already used by an active simulation instance",
        )
        .with_message_key("app.simulation.deployments.messages.portOccupied"));
    }

    let config_json = serde_json::from_str::<serde_json::Value>(&rule.config_json)
        .unwrap_or_else(|_| serde_json::json!({}));
    let behavior = config_json.get("behavior").cloned().unwrap_or(config_json);
    let launch_config = EngineLaunchConfig {
        schema_version: 1,
        protocol,
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        instance_id: instance_id.clone(),
        callback_ca_pem: state.config.callback_ca_pem.clone(),
        callback_server_name: state.config.callback_server_name.clone(),
        callback_url: state.config.event_callback_url.clone(),
        callback_token,
        endpoints: instance
            .endpoints
            .iter()
            .map(|endpoint| BoundEndpoint {
                endpoint_id: endpoint.endpoint_id.clone(),
                transport: if endpoint.transport == "udp" {
                    TransportProtocol::Udp
                } else {
                    TransportProtocol::Tcp
                },
                host_port: endpoint.host_port as u16,
                container_port: endpoint.container_port as u16,
            })
            .collect(),
        behavior,
        ssh_host_key,
        tls_identity,
    };
    let primary_host_port = instance
        .endpoints
        .first()
        .map(|endpoint| endpoint.host_port as u16)
        .ok_or_else(|| ApiError::bad_request("simulation instance requires an endpoint"))?;
    let agent_payload = StartWorkloadRequest {
        workload_kind: "simulation-rule".to_string(),
        workload_name: simulation_workload_name(&rule.id, primary_host_port, &instance_id),
        image: state.config.engine_image.clone(),
        ports: instance
            .endpoints
            .iter()
            .map(|endpoint| WorkloadPort {
                endpoint_id: endpoint.endpoint_id.clone(),
                host_port: endpoint.host_port as u16,
                container_port: endpoint.container_port as u16,
                protocol: if endpoint.transport == "udp" {
                    WorkloadTransport::Udp
                } else {
                    WorkloadTransport::Tcp
                },
            })
            .collect(),
        env: serde_json::json!({}),
        config_json: serde_json::to_value(launch_config)
            .map_err(|error| ApiError::bad_request(format!("invalid launch config: {error}")))?,
        resources: WorkloadResources {
            memory_mb: 256,
            cpu_shares: 256,
        },
    };

    match state.agent.start_workload(&agent_payload).await {
        Ok(response) => {
            let workload_id = response
                .workload_id
                .unwrap_or_else(|| format!("workload-{instance_id}"));
            instance = db::update_instance_status(
                &state.db,
                &instance_id,
                "running",
                Some(&workload_id),
                None,
            )
            .await?
            .ok_or_else(|| ApiError::not_found("instance not found after deployment"))?;
        }
        Err(err)
            if err
                .downcast_ref::<AgentApiError>()
                .is_some_and(AgentApiError::is_port_unavailable) =>
        {
            db::delete_instance(&state.db, &instance_id).await?;
            emit_operation_event(
                &state,
                operation_event_builder(
                    "instance_deployed",
                    "部署仿真实例",
                    "Deploy simulation instance",
                    "simulation_instance",
                    &instance_id,
                    (OperationOutcome::Failure, OperationImpact::Error),
                    operation_context.as_deref(),
                )
                .error("PORT_UNAVAILABLE", "Requested host port is unavailable")
                .build()
                .expect("static operation event must be valid"),
            )
            .await;
            return Err(ApiError::conflict(
                "one or more endpoint bindings are unavailable on the target node",
            )
            .with_message_key("app.simulation.deployments.messages.portOccupied"));
        }
        Err(err) => {
            let error_message = format!("{err:#}");
            instance = db::update_instance_status(
                &state.db,
                &instance_id,
                "error",
                None,
                Some(&error_message),
            )
            .await?
            .ok_or_else(|| ApiError::not_found("instance not found after deployment failure"))?;
        }
    }

    let (outcome, impact) = if instance.status == "running" {
        (OperationOutcome::Success, OperationImpact::Info)
    } else {
        (OperationOutcome::Failure, OperationImpact::Error)
    };
    let mut audit = operation_event_builder(
        "instance_deployed",
        "部署仿真实例",
        "Deploy simulation instance",
        "simulation_instance",
        &instance_id,
        (outcome, impact),
        operation_context.as_deref(),
    );
    if instance.status != "running" {
        audit = audit.error("INSTANCE_DEPLOY_FAILED", "Simulation deployment failed");
    }
    emit_operation_event(
        &state,
        audit.build().expect("static operation event must be valid"),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(ApiEnvelope {
            success: true,
            data: instance,
        }),
    ))
}

/// 串行撤销指定仿真实例，依次回收 Agent 工作负载、PCAP 文件和数据库记录。
async fn undeploy_instance(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let operation_context = operation_context(&headers);
    let _guard = state.instance_lifecycle_locks.lock(&id).await;
    ensure_not_importing(&state, &id).await?;
    let Some(instance) = db::get_instance(&state.db, &id).await? else {
        return Err(ApiError::not_found("instance not found"));
    };
    if let Some(workload_id) = instance.workload_id.as_deref()
        && let Err(err) = state.agent.stop_workload(workload_id).await
    {
        let error_message = format!("{err:#}");
        db::update_instance_status(
            &state.db,
            &id,
            "error",
            instance.workload_id.as_deref(),
            Some(&error_message),
        )
        .await?;
        emit_operation_event(
            &state,
            operation_event_builder(
                "instance_undeployed",
                "撤销仿真实例",
                "Undeploy simulation instance",
                "simulation_instance",
                &id,
                (OperationOutcome::Failure, OperationImpact::Error),
                operation_context.as_deref(),
            )
            .error("INSTANCE_UNDEPLOY_FAILED", "Simulation undeployment failed")
            .build()
            .expect("static operation event must be valid"),
        )
        .await;
        return Err(ApiError::from(err));
    }
    if let Err(err) =
        pcap::remove_capture_file(&state.config.data_dir, instance.pcap_file_path.as_deref()).await
    {
        let error_message = format!("{err:#}");
        db::update_instance_status(
            &state.db,
            &id,
            "error",
            instance.workload_id.as_deref(),
            Some(&error_message),
        )
        .await?;
        emit_operation_event(
            &state,
            operation_event_builder(
                "instance_undeployed",
                "撤销仿真实例",
                "Undeploy simulation instance",
                "simulation_instance",
                &id,
                (OperationOutcome::Failure, OperationImpact::Error),
                operation_context.as_deref(),
            )
            .error(
                "INSTANCE_PCAP_CLEANUP_FAILED",
                "Simulation PCAP cleanup failed",
            )
            .build()
            .expect("static operation event must be valid"),
        )
        .await;
        return Err(ApiError::from(err));
    }
    let deleted = instance;
    db::delete_instance(&state.db, &id).await?;
    emit_operation_event(
        &state,
        operation_event(
            "instance_undeployed",
            "撤销仿真实例",
            "Undeploy simulation instance",
            "simulation_instance",
            &id,
            (OperationOutcome::Success, OperationImpact::Warning),
            operation_context.as_deref(),
        ),
    )
    .await;
    Ok(Json(ApiEnvelope {
        success: true,
        data: deleted,
    }))
}

/// 将本地活动实例与 Agent 现存工作负载对账，标记已丢失负载的实例为非活动。
///
/// Agent 列表不可用时保留本地状态，避免因短暂通信故障误判实例已停止。
async fn reconcile_instances_with_agent(state: &AppState) -> ApiResult<Vec<Instance>> {
    let instances = db::list_instances(&state.db).await?;
    let workloads = match state.agent.list_workloads().await {
        Ok(workloads) => workloads,
        Err(err) => {
            tracing::debug!("skip instance reconcile because Agent workload list failed: {err:#}");
            return Ok(instances);
        }
    };

    let workload_ids = workloads
        .into_iter()
        .filter(|workload| workload.suite_instance_id == state.config.suite_instance_id)
        .map(|workload| workload.workload_id)
        .collect::<HashSet<_>>();
    let mut reconciled = Vec::with_capacity(instances.len());
    for instance in instances {
        if should_mark_instance_inactive(&instance, &workload_ids) {
            let updated =
                db::update_instance_status(&state.db, &instance.id, "inactive", None, None)
                    .await?
                    .unwrap_or(instance);
            reconciled.push(updated);
        } else {
            reconciled.push(instance);
        }
    }
    Ok(reconciled)
}

/// 判断处于部署中或运行中的实例是否已丢失对应 Agent 工作负载。
fn should_mark_instance_inactive(instance: &Instance, workload_ids: &HashSet<String>) -> bool {
    matches!(instance.status.as_str(), "deploying" | "running")
        && instance
            .workload_id
            .as_ref()
            .is_some_and(|workload_id| !workload_ids.contains(workload_id))
}

/// 串行启动指定运行实例的整负载抓包，并安排超时自动停止任务。
async fn start_pcap(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    options: Option<Json<pcap::CaptureOptions>>,
) -> ApiResult<impl IntoResponse> {
    let duration = options.map_or(pcap::DEFAULT_DURATION, |Json(body)| body.duration_seconds);
    if !pcap::valid_duration(duration) {
        return Err(ApiError::bad_request("unsupported durationSeconds"));
    }
    let operation_context = operation_context(&headers);
    let _guard = state.instance_lifecycle_locks.lock(&id).await;
    let Some(instance) = db::get_instance(&state.db, &id).await? else {
        return Err(ApiError::not_found("instance not found"));
    };
    if instance.status != "running" {
        return Err(ApiError::bad_request("instance is not running"));
    }
    if instance.pcap_status == "capturing" {
        return Ok(Json(ApiEnvelope {
            success: true,
            data: instance,
        }));
    }
    if instance.pcap_status == "ready" {
        return Err(ApiError::conflict(
            "delete the saved PCAP before starting another capture",
        ));
    }
    let workload_id = instance
        .workload_id
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("instance workload is missing"))?;
    let capture = match state.agent.start_pcap(workload_id, duration).await {
        Ok(capture) => capture,
        Err(error) => {
            emit_operation_event(
                &state,
                operation_event_builder(
                    "capture_started",
                    "开始抓包",
                    "Start capture",
                    "simulation_instance",
                    &id,
                    (OperationOutcome::Failure, OperationImpact::Error),
                    operation_context.as_deref(),
                )
                .error("CAPTURE_START_FAILED", "Capture start failed")
                .build()
                .expect("static operation event must be valid"),
            )
            .await;
            return Err(error.into());
        }
    };
    let started_at = chrono::Utc::now().timestamp();
    let persisted = db::update_pcap_state(
        &state.db,
        &id,
        db::PcapState::Capturing {
            started_at,
            duration_seconds: capture.duration_seconds,
            capture_id: &capture.capture_id,
        },
    )
    .await;
    let updated = match persisted {
        Ok(Some(updated)) => updated,
        result => {
            // 数据库未登记时撤销已启动的抓包，避免占用工作负载端点。
            let _ = state
                .agent
                .stop_pcap(workload_id, &capture.capture_id)
                .await;
            return Err(result
                .err()
                .unwrap_or_else(|| anyhow::anyhow!("instance disappeared"))
                .into());
        }
    };
    schedule_pcap_auto_stop(&state, &updated);
    emit_operation_event(
        &state,
        operation_event(
            "capture_started",
            "开始抓包",
            "Start capture",
            "simulation_instance",
            &id,
            (OperationOutcome::Success, OperationImpact::Info),
            operation_context.as_deref(),
        ),
    )
    .await;
    Ok(Json(ApiEnvelope {
        success: true,
        data: updated,
    }))
}

/// 停止指定实例的抓包，将有效 PCAP 持久化后更新实例状态。
async fn stop_pcap(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let operation_context = operation_context(&headers);
    let Some(instance) = db::get_instance(&state.db, &id).await? else {
        return Err(ApiError::not_found("instance not found"));
    };
    if instance.pcap_status != "capturing" {
        return Ok(Json(ApiEnvelope {
            success: true,
            data: instance,
        }));
    }
    // 浏览器关闭也要让已领取的文件流落盘，迟到的停止操作不得结束下一次会话。
    let task_state = state.clone();
    let capture_id = instance
        .pcap_capture_id
        .ok_or_else(|| ApiError::conflict("missing capture id"))?;
    let result =
        tokio::spawn(
            async move { finalize_pcap_capture(&task_state, &instance.id, &capture_id).await },
        )
        .await
        .map_err(anyhow::Error::from)?;
    let updated = match result {
        Ok(Some((updated, true))) => updated,
        Ok(Some((updated, false))) => {
            return Ok(Json(ApiEnvelope {
                success: true,
                data: updated,
            }));
        }
        Ok(None) => return Err(ApiError::not_found("instance not found")),
        Err(error) => {
            emit_operation_event(
                &state,
                operation_event_builder(
                    "capture_stopped",
                    "停止抓包",
                    "Stop capture",
                    "simulation_instance",
                    &id,
                    (OperationOutcome::Failure, OperationImpact::Error),
                    operation_context.as_deref(),
                )
                .error("CAPTURE_STOP_FAILED", "Capture stop failed")
                .build()
                .expect("static operation event must be valid"),
            )
            .await;
            return Err(error);
        }
    };
    emit_operation_event(
        &state,
        operation_event(
            "capture_stopped",
            "停止抓包",
            "Stop capture",
            "simulation_instance",
            &id,
            (OperationOutcome::Success, OperationImpact::Info),
            operation_context.as_deref(),
        ),
    )
    .await;
    Ok(Json(ApiEnvelope {
        success: true,
        data: updated,
    }))
}

/// 按持久化的开始时间恢复任务，浏览器关闭后也能及时领取超限文件。
pub(crate) fn schedule_pcap_auto_stop(state: &Arc<AppState>, instance: &Instance) {
    let (Some(start), Some(capture_id), Some(workload_id)) = (
        instance.pcap_start_time,
        instance.pcap_capture_id.clone(),
        instance.workload_id.clone(),
    ) else {
        return;
    };
    if instance.pcap_status != "capturing" {
        return;
    }
    let deadline = start.saturating_add(instance.pcap_duration_seconds);
    let instance_id = instance.id.clone();
    let weak = Arc::downgrade(state);
    tokio::spawn(async move {
        loop {
            let remaining = deadline.saturating_sub(chrono::Utc::now().timestamp());
            let delay = remaining.clamp(0, 5) as u64;
            tokio::time::sleep(Duration::from_secs(delay)).await;
            let Some(state) = weak.upgrade() else {
                return;
            };
            match db::get_instance(&state.db, &instance_id).await {
                Ok(Some(current)) if current.pcap_capture_id.as_deref() == Some(&capture_id) => {}
                Ok(_) => return,
                Err(error) => {
                    tracing::warn!(%error, "failed to read active capture");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            }
            let expired = chrono::Utc::now().timestamp() >= deadline;
            match state.agent.pcap_completed(&workload_id, &capture_id).await {
                Ok(false) if !expired => continue,
                Err(error)
                    if error
                        .downcast_ref::<AgentApiError>()
                        .is_some_and(AgentApiError::is_not_found) =>
                {
                    // 领取窗口已过或 Agent 已重启，仅释放同一会话的状态。
                    let _guard = state.instance_lifecycle_locks.lock(&instance_id).await;
                    if let Ok(Some(current)) = db::get_instance(&state.db, &instance_id).await
                        && current.pcap_capture_id.as_deref() == Some(&capture_id)
                    {
                        tracing::warn!(%instance_id, %capture_id, "Agent no longer holds capture");
                        if db::update_pcap_state(&state.db, &instance_id, db::PcapState::Idle)
                            .await
                            .is_ok()
                        {
                            return;
                        }
                    }
                }
                Err(error) if !expired => {
                    tracing::debug!(%error, "capture status unavailable");
                    continue;
                }
                _ => {
                    if auto_stop_pcap(&state, &instance_id, &capture_id).await {
                        return;
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

/// 结束匹配的抓包；临时失败时允许后台任务重试。
async fn auto_stop_pcap(state: &AppState, instance_id: &str, capture_id: &str) -> bool {
    match finalize_pcap_capture(state, instance_id, capture_id).await {
        Ok(Some((_, true))) => {
            emit_operation_event(
                state,
                operation_event(
                    "capture_stopped",
                    "停止抓包",
                    "Stop capture",
                    "simulation_instance",
                    instance_id,
                    (OperationOutcome::Success, OperationImpact::Info),
                    None,
                ),
            )
            .await;
        }
        Ok(Some((_, false)) | None) => {}
        Err(error) => {
            tracing::error!(
                instance_id,
                capture_id,
                ?error,
                "failed to collect completed pcap capture"
            );
            emit_operation_event(
                state,
                operation_event_builder(
                    "capture_stopped",
                    "停止抓包",
                    "Stop capture",
                    "simulation_instance",
                    instance_id,
                    (OperationOutcome::Failure, OperationImpact::Error),
                    None,
                )
                .error("CAPTURE_AUTO_STOP_FAILED", "Capture auto stop failed")
                .build()
                .expect("static operation event must be valid"),
            )
            .await;
            // 下一轮先核对会话标识，已领取并写入失败状态的会话不会再次请求 Agent。
            return false;
        }
    }
    true
}

/// 在实例生命周期锁内结束抓包并完成 PCAP 状态转换。
///
/// `expected_capture_id` 用于拒绝已过期的手动或自动停止任务；返回值中的布尔值表示本次是否
/// 实际结束了抓包。只含 PCAP 头的空结果转为 `idle`，其他结果写入数据目录并转为 `ready`。
async fn finalize_pcap_capture(
    state: &AppState,
    instance_id: &str,
    expected_capture_id: &str,
) -> ApiResult<Option<(Instance, bool)>> {
    let _guard = state.instance_lifecycle_locks.lock(instance_id).await;
    let Some(instance) = db::get_instance(&state.db, instance_id).await? else {
        return Ok(None);
    };
    if instance.pcap_status != "capturing"
        || instance.pcap_capture_id.as_deref() != Some(expected_capture_id)
    {
        return Ok(Some((instance, false)));
    }
    let workload_id = instance
        .workload_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("instance workload is missing"))?;
    let response = state
        .agent
        .stop_pcap(workload_id, expected_capture_id)
        .await?;
    // 收到响应头后 Agent 已结束采集并交出文件，此后的失败不能重新领取。
    if let Err(error) = save_pcap_response(state, &instance, response).await {
        db::write_pcap_state(&state.db, instance_id, db::PcapState::Failed).await?;
        return Err(ApiError::from(error).with_message_key(CAPTURE_SAVE_FAILED));
    }
    Ok(db::get_instance(&state.db, instance_id)
        .await?
        .map(|updated| (updated, true)))
}

/// 在持有实例锁期间公开保存进度，只有完整落盘后才发布成品标识。
async fn save_pcap_response(
    state: &AppState,
    instance: &Instance,
    response: reqwest::Response,
) -> anyhow::Result<()> {
    db::write_pcap_state(
        &state.db,
        &instance.id,
        db::PcapState::Saving {
            duration_seconds: instance.pcap_duration_seconds,
        },
    )
    .await?;
    let size_limited = response
        .headers()
        .get("x-veydeck-pcap-size-limited")
        .is_some_and(|value| value == "true");
    let artifact = Uuid::now_v7().to_string();
    let file_name = pcap::capture_file_name(&artifact);
    let size = response.content_length().unwrap_or_default() as i64;
    let next = if pcap::save_capture(&state.config.data_dir, &file_name, response).await? {
        db::PcapState::Ready {
            file_name: &file_name,
            artifact: &artifact,
            size,
            size_limited,
            duration_seconds: instance.pcap_duration_seconds,
        }
    } else {
        db::PcapState::Idle
    };
    db::write_pcap_state(&state.db, &instance.id, next).await
}

/// 删除指定实例的活动抓包、持久化文件和 PCAP 状态。
async fn delete_pcap(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let operation_context = operation_context(&headers);
    let _guard = state.instance_lifecycle_locks.lock(&id).await;
    ensure_not_importing(&state, &id).await?;
    let Some(instance) = db::get_instance(&state.db, &id).await? else {
        return Err(ApiError::not_found("instance not found"));
    };
    if instance.pcap_status == "capturing"
        && let (Some(workload_id), Some(capture_id)) = (
            instance.workload_id.as_deref(),
            instance.pcap_capture_id.as_deref(),
        )
        && let Err(error) = state.agent.stop_pcap(workload_id, capture_id).await
    {
        emit_operation_event(
            &state,
            operation_event_builder(
                "capture_deleted",
                "删除抓包",
                "Delete capture",
                "simulation_instance",
                &id,
                (OperationOutcome::Failure, OperationImpact::Error),
                operation_context.as_deref(),
            )
            .error("CAPTURE_DELETE_FAILED", "Capture deletion failed")
            .build()
            .expect("static operation event must be valid"),
        )
        .await;
        return Err(error.into());
    }
    if let Err(error) =
        pcap::remove_capture_file(&state.config.data_dir, instance.pcap_file_path.as_deref()).await
    {
        emit_operation_event(
            &state,
            operation_event_builder(
                "capture_deleted",
                "删除抓包",
                "Delete capture",
                "simulation_instance",
                &id,
                (OperationOutcome::Failure, OperationImpact::Error),
                operation_context.as_deref(),
            )
            .error("CAPTURE_FILE_DELETE_FAILED", "Capture file deletion failed")
            .build()
            .expect("static operation event must be valid"),
        )
        .await;
        return Err(error.into());
    }
    let updated = db::update_pcap_state(&state.db, &id, db::PcapState::Idle)
        .await?
        .unwrap_or(instance);
    emit_operation_event(
        &state,
        operation_event(
            "capture_deleted",
            "删除抓包",
            "Delete capture",
            "simulation_instance",
            &id,
            (OperationOutcome::Success, OperationImpact::Warning),
            operation_context.as_deref(),
        ),
    )
    .await;
    Ok(Json(ApiEnvelope {
        success: true,
        data: updated,
    }))
}

/// 沿用列表中显示的规则编号，文件名仅包含受控字符和数字。
fn capture_download_name(instance: &Instance) -> String {
    let port = instance
        .endpoints
        .iter()
        .find(|endpoint| endpoint.endpoint_id == "main")
        .or_else(|| instance.endpoints.first())
        .map_or(0, |endpoint| endpoint.host_port);
    let id = &instance.rule_id;
    let digits = id
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap_or_default();
    let number = digits.parse::<u64>().unwrap_or_else(|_| {
        // 自定义规则使用 UUID，与前端 uiRuleId 的 32 位散列保持一致。
        let hash = id.encode_utf16().fold(0u32, |hash, c| {
            hash.wrapping_mul(31).wrapping_add(u32::from(c))
        });
        u64::from(1_000_000 + hash % 900_000_000)
    });
    format!("veydeck-{port}-{number}.pcap")
}

/// 下载指定实例已就绪的 PCAP 文件，并对成功或失败结果记录操作审计。
async fn download_pcap(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let operation_context = operation_context(&headers);
    let instance = match db::get_instance(&state.db, &id).await {
        Ok(Some(instance)) => instance,
        Ok(None) => {
            emit_capture_download_failure(
                &state,
                &id,
                operation_context.as_deref(),
                "INSTANCE_NOT_FOUND",
                "Simulation instance not found",
            )
            .await;
            return Err(ApiError::not_found("instance not found"));
        }
        Err(error) => {
            emit_capture_download_failure(
                &state,
                &id,
                operation_context.as_deref(),
                "INSTANCE_READ_FAILED",
                "Simulation instance lookup failed",
            )
            .await;
            return Err(error.into());
        }
    };
    let Some(file) = instance.pcap_file_path.as_deref() else {
        emit_capture_download_failure(
            &state,
            &id,
            operation_context.as_deref(),
            "CAPTURE_NOT_READY",
            "Capture is not ready for download",
        )
        .await;
        return Err(ApiError::not_found("pcap file not found"));
    };
    let file =
        match tokio::fs::File::open(pcap::capture_file_path(&state.config.data_dir, file)?).await {
            Ok(bytes) => bytes,
            Err(_) => {
                emit_capture_download_failure(
                    &state,
                    &id,
                    operation_context.as_deref(),
                    "CAPTURE_READ_FAILED",
                    "Capture file could not be read",
                )
                .await;
                return Err(ApiError::not_found("pcap file not found"));
            }
        };
    let length = file.metadata().await.map_err(anyhow::Error::from)?.len();
    let disposition = format!(
        "attachment; filename=\"{}\"",
        capture_download_name(&instance)
    );
    emit_operation_event(
        &state,
        operation_event(
            "capture_downloaded",
            "下载抓包",
            "Download capture",
            "simulation_instance",
            &id,
            (OperationOutcome::Success, OperationImpact::Info),
            operation_context.as_deref(),
        ),
    )
    .await;
    Ok((
        [
            ("content-type", "application/vnd.tcpdump.pcap"),
            ("content-disposition", disposition.as_str()),
            ("content-length", &length.to_string()),
            ("cache-control", "no-store"),
        ],
        axum::body::Body::from_stream(tokio_util::io::ReaderStream::with_capacity(
            file,
            pcap::BUFFER_BYTES,
        )),
    )
        .into_response())
}

/// 提交 PCAP 下载失败操作事件，统一携带实例目标和错误语义。
async fn emit_capture_download_failure(
    state: &AppState,
    instance_id: &str,
    operation_context_id: Option<&str>,
    error_code: &str,
    error_summary: &str,
) {
    let event = operation_event_builder(
        "capture_downloaded",
        "下载抓包",
        "Download capture",
        "simulation_instance",
        instance_id,
        (OperationOutcome::Failure, OperationImpact::Error),
        operation_context_id,
    )
    .error(error_code, error_summary)
    .build()
    .expect("static operation event must be valid");
    emit_operation_event(state, event).await;
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditLogQuery {
    #[serde(default = "default_audit_log_page")]
    page: u32,
    #[serde(default = "default_audit_log_page_size")]
    page_size: u32,
}

fn default_audit_log_page() -> u32 {
    1
}

fn default_audit_log_page_size() -> u32 {
    50
}

/// 校验分页参数并返回指定实例的审计日志页。
async fn list_instance_logs(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<AuditLogQuery>,
) -> ApiResult<impl IntoResponse> {
    if query.page == 0 {
        return Err(ApiError::bad_request("page must be greater than zero"));
    }
    if query.page_size == 0 || query.page_size > 200 {
        return Err(ApiError::bad_request("pageSize must be between 1 and 200"));
    }
    if db::get_instance(&state.db, &id).await?.is_none() {
        return Err(ApiError::not_found("simulation instance not found"));
    }
    let (total, records) =
        db::list_instance_logs(&state.db, &id, query.page, query.page_size).await?;
    Ok(Json(ApiEnvelope {
        success: true,
        data: AuditLogPage {
            total,
            page: query.page,
            page_size: query.page_size,
            records,
        },
    }))
}

/// 接收仿真引擎上报的运行时事件，校验回调令牌与端点归属后写入审计日志。
async fn record_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<EventRequest>,
) -> ApiResult<impl IntoResponse> {
    validate_runtime_event(&payload)?;
    let Some(instance) = db::get_instance(&state.db, &payload.instance_id).await? else {
        return Err(ApiError::not_found("simulation instance not found"));
    };
    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if !presented.is_some_and(|token| {
        constant_time_eq::constant_time_eq(token.as_bytes(), instance.callback_token.as_bytes())
    }) {
        return Err(ApiError::unauthorized("invalid simulation callback token"));
    }
    if !instance
        .endpoints
        .iter()
        .any(|endpoint| endpoint.endpoint_id == payload.endpoint_id)
    {
        return Err(ApiError::bad_request(
            "event endpoint does not belong to instance",
        ));
    }
    let log = match state.audit_logs.write(payload).await {
        Ok(log) => log,
        Err(db::AuditLogWriteError::InstanceNotFound) => {
            return Err(ApiError::not_found("simulation instance not found"));
        }
        Err(db::AuditLogWriteError::Internal(error)) => return Err(error.into()),
    };
    Ok((
        StatusCode::CREATED,
        Json(ApiEnvelope {
            success: true,
            data: log,
        }),
    ))
}

/// 校验运行时事件的版本、标识符、时间戳以及元数据和载荷大小边界。
fn validate_runtime_event(event: &EventRequest) -> ApiResult<()> {
    if event.schema_version != 1 {
        return Err(ApiError::bad_request(
            "only simulation runtime event schemaVersion 1 is supported",
        ));
    }
    Uuid::parse_str(&event.event_id)
        .map_err(|_| ApiError::bad_request("eventId must be a UUID"))?;
    if event.event_type.is_empty()
        || event.event_type.len() > 64
        || !event
            .event_type
            .chars()
            .all(|value| value.is_ascii_lowercase() || value.is_ascii_digit() || value == '_')
    {
        return Err(ApiError::bad_request("eventType is invalid"));
    }
    if event.summary.is_empty() || event.summary.len() > 2_048 {
        return Err(ApiError::bad_request(
            "event summary must contain between 1 and 2048 bytes",
        ));
    }
    if !event.metadata.is_object()
        || serde_json::to_vec(&event.metadata).is_ok_and(|value| value.len() > 16 * 1024)
    {
        return Err(ApiError::bad_request(
            "event metadata is invalid or too large",
        ));
    }
    if let Some(payload) = event.payload_hex.as_deref()
        && (payload.len() > 8 * 1024
            || !payload.len().is_multiple_of(2)
            || !payload.chars().all(|value| value.is_ascii_hexdigit()))
    {
        return Err(ApiError::bad_request(
            "event payloadHex is invalid or too large",
        ));
    }
    if let Some(timestamp) = event.timestamp.as_deref() {
        chrono::DateTime::parse_from_rfc3339(timestamp)
            .map_err(|_| ApiError::bad_request("event timestamp must be RFC 3339"))?;
    }
    Ok(())
}

fn parse_protocol(protocol: &str) -> ApiResult<ProtocolId> {
    ProtocolId::from_str(protocol).map_err(ApiError::bad_request)
}

/// 使用静态语义字段构建完整操作审计事件。
fn operation_event(
    code: &str,
    zh_cn: &str,
    en_us: &str,
    target_kind: &str,
    target_id: &str,
    result: (OperationOutcome, OperationImpact),
    operation_context_id: Option<&str>,
) -> OperationEvent {
    operation_event_builder(
        code,
        zh_cn,
        en_us,
        target_kind,
        target_id,
        result,
        operation_context_id,
    )
    .build()
    .expect("static operation event must be valid")
}

/// 构建带可信操作上下文和显式资源目标的审计事件生成器。
fn operation_event_builder(
    code: &str,
    zh_cn: &str,
    en_us: &str,
    target_kind: &str,
    target_id: &str,
    result: (OperationOutcome, OperationImpact),
    operation_context_id: Option<&str>,
) -> veydeck_suite_runtime::OperationEventBuilder {
    let builder =
        OperationEvent::builder(code, zh_cn, en_us, result.0, result.1).target(OperationTarget {
            kind: target_kind.to_string(),
            id: target_id.to_string(),
            display_name: None,
            ownership: None,
        });
    match operation_context_id {
        Some(value) => builder.operation_context_id(value),
        None => builder,
    }
}

/// 从代理注入的请求头中提取并规范化可信操作上下文标识符。
fn operation_context(headers: &HeaderMap) -> Option<String> {
    veydeck_suite_runtime::operation_context_from_header(
        headers
            .get(veydeck_suite_runtime::OPERATION_CONTEXT_HEADER)
            .and_then(|value| value.to_str().ok()),
    )
}

/// 向 Agent 提交操作审计事件；提交失败只记录服务端错误，不改写业务结果。
async fn emit_operation_event(state: &AppState, event: OperationEvent) {
    if let Err(error) = state.agent.submit_operation_event(&event).await {
        tracing::error!(event_id = %event.event_id, %error, "operation audit event was not accepted");
    }
}

impl ApiError {
    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
            message_key: None,
            cause: None,
        }
    }
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
            message_key: None,
            cause: None,
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
            message_key: None,
            cause: None,
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
            message_key: None,
            cause: None,
        }
    }

    fn with_message_key(mut self, message_key: impl Into<String>) -> Self {
        self.message_key = Some(message_key.into());
        self
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(value: anyhow::Error) -> Self {
        let message = value.to_string();
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message,
            message_key: None,
            cause: Some(value),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            tracing::error!(
                status = %self.status,
                message = %self.message,
                error = %error_detail(self.cause.as_ref(), &self.message),
                "HTTP request handling failed"
            );
        }
        (
            self.status,
            Json(ErrorEnvelope {
                success: false,
                message: self.message,
                message_key: self.message_key,
            }),
        )
            .into_response()
    }
}

/// 生成用于服务端日志的完整错误链，同时为无底层错误的 500 保留可诊断消息。
fn error_detail(cause: Option<&anyhow::Error>, message: &str) -> String {
    cause
        .map(|error| format!("{error:#}"))
        .unwrap_or_else(|| message.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulation_workload_name_uses_host_port_rule_number_and_instance_suffix() {
        assert_eq!(
            simulation_workload_name(
                "sim-rule-190001",
                8080,
                "sim-019f409d-8e1d-73e0-f3dc45e75209"
            ),
            "8080-190001-e75209"
        );
    }

    #[test]
    fn simulation_workload_name_keeps_local_rule_identifier() {
        assert_eq!(
            simulation_workload_name(
                "rule-019ff3b6-bb91-7f40-bee8-fb4689a0e599",
                2222,
                "sim-019f409d-8e1d-73e0-f3dc45abcdef"
            ),
            "2222-019ff3b6-bb91-7f40-bee8-fb4689a0e599-abcdef"
        );
    }

    #[test]
    fn internal_error_detail_contains_complete_error_chain() {
        let error = anyhow::anyhow!("database is locked").context("failed to list rules");
        let detail = error_detail(Some(&error), "fallback");

        assert!(detail.contains("failed to list rules"));
        assert!(detail.contains("database is locked"));
    }

    #[tokio::test]
    async fn internal_error_response_keeps_existing_envelope() {
        let response = ApiError::from(anyhow::anyhow!("database unavailable")).into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice::<serde_json::Value>(&body).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "success": false,
                "message": "database unavailable"
            })
        );
    }

    /// 隔离测试用的套件数据卷和本地 Runtime 描述。
    fn test_capture_config(data_dir: &tempfile::TempDir) -> crate::Config {
        crate::Config {
            http_port: 8080,
            data_dir: data_dir.path().to_path_buf(),
            frontend_dir: data_dir.path().to_path_buf(),
            agent_runtime_path: data_dir.path().join("runtime.json"),
            suite_id: "veydeck.protocol-simulation".to_string(),
            suite_instance_id: "suite-instance-1".to_string(),
            engine_image: "protocol-simulation-engine:test".to_string(),
            callback_ca_pem: String::new(),
            callback_server_name: String::new(),
            event_callback_url: protocol_simulation_common::DEFAULT_EVENT_CALLBACK_URL.to_string(),
            audit_max_per_instance: 10_000,
        }
    }

    /// 为采集和下载测试创建一个无真实工作负载的实例。
    async fn seed_capture_instance(state: &AppState) {
        sqlx::query("INSERT INTO rules (id,name,protocol,default_port,config_json) VALUES ('r1','test','http',80,'{}')")
            .execute(&state.db).await.unwrap();
        sqlx::query("INSERT INTO instances (id, rule_id,rule_name,protocol,callback_token,status,workload_id) VALUES ('i1','r1','test','http','test','running','w1')")
            .execute(&state.db).await.unwrap();
    }

    /// 升级只为已有成品分配一次标识，后续重启保留关联和文件名。
    #[tokio::test]
    async fn ready_capture_identity_survives_upgrade_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_capture_config(&dir);
        let state = AppState::initialize(config.clone()).await.unwrap();
        seed_capture_instance(&state).await;
        let path = dir.path().join("pcap");
        tokio::fs::create_dir_all(&path).await.unwrap();
        tokio::fs::write(path.join("pcap_i1.pcap"), [0; 44])
            .await
            .unwrap();
        sqlx::query(
            "UPDATE instances SET pcap_status='ready',pcap_file_path='pcap_i1.pcap' WHERE id='i1'",
        )
        .execute(&state.db)
        .await
        .unwrap();
        drop(state);
        let state = AppState::initialize(config.clone()).await.unwrap();
        let ready = db::get_instance(&state.db, "i1").await.unwrap().unwrap();
        assert_eq!(ready.pcap_file_size, Some(44));
        let id = ready.pcap_artifact_id.unwrap();
        assert!(Uuid::parse_str(&id).is_ok());
        drop(state);
        let state = AppState::initialize(config).await.unwrap();
        let current = db::get_instance(&state.db, "i1").await.unwrap().unwrap();
        assert_eq!(current.pcap_artifact_id, Some(id));
        assert_eq!(current.pcap_file_path.as_deref(), Some("pcap_i1.pcap"));
    }

    /// 在回环接口上分块生成、落盘并经下载路由回读满额文件。
    #[tokio::test]
    #[ignore = "需要 512 MiB 临时磁盘空间"]
    async fn stream_512_mib_capture_through_storage_and_download() {
        use tokio::io::AsyncReadExt;
        const SIZE: u64 = 536_870_912;
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::initialize(test_capture_config(&dir))
            .await
            .unwrap();
        seed_capture_instance(&state).await;
        let app = router(state.clone()).route(
            "/synthetic",
            get(|| async {
                let stream = tokio_util::io::ReaderStream::with_capacity(
                    tokio::io::repeat(42).take(SIZE),
                    pcap::BUFFER_BYTES,
                );
                (
                    [("content-length", SIZE.to_string())],
                    axum::body::Body::from_stream(stream),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let response = client
            .get(format!("{base}/synthetic"))
            .send()
            .await
            .unwrap();
        let name = pcap::capture_file_name("i1");
        assert!(
            pcap::save_capture(dir.path(), &name, response)
                .await
                .unwrap()
        );
        db::update_pcap_state(
            &state.db,
            "i1",
            db::PcapState::Ready {
                file_name: &name,
                artifact: "019ff3b6-bb91-7f40-bee8-fb4689a0e599",
                size: SIZE as i64,
                size_limited: true,
                duration_seconds: 300,
            },
        )
        .await
        .unwrap();
        let url = format!("{base}/api/pcap-artifacts/019ff3b6-bb91-7f40-bee8-fb4689a0e599");
        let task = Uuid::now_v7().to_string();
        let leased = client
            .post(&url)
            .header("x-veydeck-import-task", &task)
            .send()
            .await
            .unwrap();
        assert_eq!(leased.headers()["x-veydeck-capture-size"], SIZE.to_string());
        let mut source = client
            .get(&url)
            .header("x-veydeck-import-task", &task)
            .send()
            .await
            .unwrap();
        assert_eq!(source.content_length(), Some(SIZE));
        let mut read = 0;
        while let Some(chunk) = source.chunk().await.unwrap() {
            read += chunk.len() as u64;
        }
        assert_eq!(read, SIZE);
        let mut download = client
            .post(format!("{base}/api/instances/i1/pcap/download"))
            .send()
            .await
            .unwrap();
        assert_eq!(download.content_length(), Some(SIZE));
        let mut received = 0;
        while let Some(chunk) = download.chunk().await.unwrap() {
            assert!(chunk.iter().all(|byte| *byte == 42));
            received += chunk.len() as u64;
        }
        assert_eq!(received, SIZE);
        server.abort();
    }

    /// 绑定隔离的本地 Agent 替身，仅公开取证能力。
    #[cfg(unix)]
    async fn capture_listener(config: &crate::Config) -> tokio::net::UnixListener {
        use serde_json::json;
        let socket = config.data_dir.join("agent.sock");
        let token = config.data_dir.join("token");
        tokio::fs::write(&token, b"test").await.unwrap();
        let descriptor = json!({
            "schemaVersion":1, "platformVersion":"0.1.0-alpha.9",
            "suiteId":config.suite_id,"instanceId":config.suite_instance_id,
            "endpoint":{"kind":"unix","socketPath":socket,"baseUrl":"http://local"},
            "credential":{"tokenPath":token},"capabilities":["captures.manage"]
        });
        tokio::fs::write(&config.agent_runtime_path, descriptor.to_string())
            .await
            .unwrap();
        tokio::net::UnixListener::bind(&socket).unwrap()
    }

    /// 空包和写盘失败都不能发布文件，后者也不能遗留无法再次领取的会话。
    #[cfg(unix)]
    #[tokio::test]
    async fn capture_status_distinguishes_empty_failed_and_interrupted_saves() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_capture_config(&dir);
        let listener = capture_listener(&config).await;
        let app =
            Router::new().route(
                "/api/v1/agent/suite-runtime/workloads/w1/captures/{id}/finish",
                post(|Path(id): Path<String>| async move {
                    vec![0u8; if id == "empty" { 24 } else { 44 }]
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let state = AppState::initialize(config.clone()).await.unwrap();
        seed_capture_instance(&state).await;
        // 让创建 PCAP 目录失败，模拟无法写入数据卷。
        tokio::fs::write(dir.path().join("pcap"), b"blocked")
            .await
            .unwrap();
        for (capture_id, expected) in [("empty", "idle"), ("nonempty", "failed")] {
            db::write_pcap_state(
                &state.db,
                "i1",
                db::PcapState::Capturing {
                    started_at: 0,
                    duration_seconds: 60,
                    capture_id,
                },
            )
            .await
            .unwrap();
            let result = finalize_pcap_capture(&state, "i1", capture_id).await;
            assert_eq!(result.is_err(), expected == "failed");
            let Json(snapshot) = list_capture_statuses(State(state.clone())).await.unwrap();
            assert_eq!(snapshot.data.len(), 1);
            assert_eq!(snapshot.data[0].pcap_status, expected);
            assert!(snapshot.data[0].pcap_artifact_id.is_none());
            assert!(snapshot.data[0].pcap_file_path.is_none());
            assert!(
                db::get_instance(&state.db, "i1")
                    .await
                    .unwrap()
                    .unwrap()
                    .pcap_capture_id
                    .is_none()
            );
        }
        tokio::fs::remove_file(dir.path().join("pcap"))
            .await
            .unwrap();
        db::write_pcap_state(
            &state.db,
            "i1",
            db::PcapState::Saving {
                duration_seconds: 60,
            },
        )
        .await
        .unwrap();
        drop(state);
        let restarted = AppState::initialize(config).await.unwrap();
        let Json(snapshot) = list_capture_statuses(State(restarted)).await.unwrap();
        assert_eq!(snapshot.data[0].pcap_status, "failed");
        server.abort();
    }

    /// 通过模拟的本地 Agent 验证时长传递、服务重启和提前领取，不监听外部网络。
    #[cfg(unix)]
    #[tokio::test]
    async fn capture_recovers_and_collects_a_size_limited_file_after_restart() {
        use serde_json::json;
        use tokio::io::AsyncWriteExt;
        let dir = tempfile::tempdir().unwrap();
        let config = test_capture_config(&dir);
        let listener = capture_listener(&config).await;
        let (mut writer, reader) = tokio::io::duplex(64);
        let reader = Arc::new(tokio::sync::Mutex::new(Some(reader)));
        let path = "/api/v1/agent/suite-runtime/workloads/w1/captures";
        let app = Router::new()
            .route(
                path,
                post(|Json(request): Json<serde_json::Value>| async move {
                    assert_eq!(request, json!({"durationSeconds":1800}));
                    Json(json!({"captureId":"cap1","durationSeconds":1800}))
                }),
            )
            .route(
                &format!("{path}/cap1"),
                get(|| async { Json(json!({"completed":true})) }),
            )
            .route(
                &format!("{path}/cap1/finish"),
                post(move || async move {
                    let stream =
                        tokio_util::io::ReaderStream::new(reader.lock().await.take().unwrap());
                    (
                        [
                            ("x-veydeck-pcap-size-limited", "true"),
                            ("content-length", "44"),
                        ],
                        axum::body::Body::from_stream(stream),
                    )
                }),
            );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let state = AppState::initialize(config.clone()).await.unwrap();
        seed_capture_instance(&state).await;
        let start = |duration_seconds| {
            start_pcap(
                State(state.clone()),
                HeaderMap::new(),
                Path("i1".into()),
                Some(Json(pcap::CaptureOptions { duration_seconds })),
            )
        };
        assert!(start(1801).await.is_err());
        let _ = start(1800).await.unwrap();
        let _ = start(60).await.unwrap();
        let active = db::get_instance(&state.db, "i1").await.unwrap().unwrap();
        assert_eq!(active.pcap_duration_seconds, 1800);
        assert_eq!(active.pcap_capture_id.as_deref(), Some("cap1"));
        assert!(
            !finalize_pcap_capture(&state, "i1", "stale")
                .await
                .unwrap()
                .unwrap()
                .1
        );
        drop(state);
        let state = AppState::initialize(config).await.unwrap();
        let saved = tokio::time::timeout(Duration::from_secs(10), async {
            // 保持文件流打开，确认轻量接口不等待实例锁或提前暴露成品。
            loop {
                let Json(snapshot) = list_capture_statuses(State(state.clone())).await.unwrap();
                let row = &snapshot.data[0];
                if row.pcap_status == "saving" {
                    assert_eq!(row.pcap_duration_seconds, 1800);
                    assert!(row.pcap_artifact_id.is_none());
                    assert!(row.pcap_file_path.is_none());
                    let value = serde_json::to_value(row).unwrap();
                    assert!(value.get("pcapCaptureId").is_none());
                    assert!(value.get("endpoints").is_none());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            writer.write_all(&[0u8; 44]).await.unwrap();
            drop(writer);
            loop {
                let row = db::get_instance(&state.db, "i1").await.unwrap().unwrap();
                if row.pcap_status == "ready" {
                    break row;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        assert!(saved.pcap_size_limited);
        assert_eq!(saved.pcap_duration_seconds, 1800);
        let artifact = saved.pcap_artifact_id.unwrap();
        assert_eq!(saved.pcap_file_size, Some(44));
        assert!(saved.pcap_completed_at.is_some());
        let file = dir.path().join("pcap").join(saved.pcap_file_path.unwrap());
        // 只有持有租约的任务能够读取成品，旧任务不能释放新任务的租约。
        use axum::http::Method;
        let task = Uuid::now_v7().to_string();
        let other = Uuid::now_v7().to_string();
        let access = |method, owner: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("x-veydeck-import-task", owner.parse().unwrap());
            artifact_access(
                State(state.clone()),
                Path(artifact.clone()),
                method,
                headers,
            )
        };
        assert!(access(Method::GET, &task).await.is_err());
        let acquired = access(Method::POST, &task).await.unwrap();
        assert_eq!(acquired.headers()["x-veydeck-capture-size"], "44");
        assert_eq!(
            acquired.headers()["x-veydeck-capture-name"],
            "veydeck-0-1.pcap"
        );
        assert!(access(Method::POST, &task).await.is_ok());
        assert!(access(Method::POST, &other).await.is_err());
        assert!(access(Method::GET, &other).await.is_err());
        assert!(access(Method::DELETE, &other).await.is_ok());
        assert!(
            delete_pcap(State(state.clone()), HeaderMap::new(), Path("i1".into()))
                .await
                .is_err()
        );
        let body = access(Method::GET, &task).await.unwrap().into_body();
        assert_eq!(axum::body::to_bytes(body, 44).await.unwrap().len(), 44);
        sqlx::query("UPDATE instances SET pcap_import_until=0 WHERE id='i1'")
            .execute(&state.db)
            .await
            .unwrap();
        assert!(access(Method::GET, &task).await.is_err());
        assert!(access(Method::POST, &other).await.is_ok());
        assert!(access(Method::DELETE, &other).await.is_ok());
        assert_eq!(tokio::fs::metadata(&file).await.unwrap().len(), 44);
        let download = download_pcap(State(state.clone()), HeaderMap::new(), Path("i1".into()))
            .await
            .unwrap();
        assert_eq!(download.headers()["content-length"], "44");
        assert_eq!(download.headers()["cache-control"], "no-store");
        assert_eq!(
            download.headers()["content-disposition"],
            "attachment; filename=\"veydeck-0-1.pcap\""
        );
        assert_eq!(
            axum::body::to_bytes(download.into_body(), 44)
                .await
                .unwrap()
                .len(),
            44
        );
        let _ = delete_pcap(State(state.clone()), HeaderMap::new(), Path("i1".into()))
            .await
            .unwrap();
        assert!(!file.exists());
        assert!(access(Method::POST, &task).await.is_err());
        assert_eq!(
            db::get_instance(&state.db, "i1")
                .await
                .unwrap()
                .unwrap()
                .pcap_duration_seconds,
            300
        );
        server.abort();
    }

    #[tokio::test]
    async fn expired_capture_task_ignores_an_already_deleted_instance() {
        let data_dir = tempfile::tempdir().unwrap();
        let state = AppState::initialize(test_capture_config(&data_dir))
            .await
            .unwrap();
        let result = finalize_pcap_capture(&state, "missing-instance", "capture-1")
            .await
            .unwrap();

        assert!(result.is_none());
    }

    #[test]
    fn operation_event_contains_only_trusted_semantic_fields() {
        let event = operation_event(
            "instance_deployed",
            "部署仿真实例",
            "Deploy simulation instance",
            "simulation_instance",
            "sim-1",
            (OperationOutcome::Success, OperationImpact::Info),
            Some("context-1"),
        );
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["eventCode"], "instance_deployed");
        assert_eq!(value["operationContextId"], "context-1");
        assert_eq!(value["target"]["id"], "sim-1");
        assert!(value.get("actor").is_none());
        assert!(value.get("module").is_none());
    }

    #[test]
    fn capture_download_event_targets_instance_without_task_id_or_file_path() {
        let event = operation_event(
            "capture_downloaded",
            "下载抓包",
            "Download capture",
            "simulation_instance",
            "sim-1",
            (OperationOutcome::Success, OperationImpact::Info),
            Some("context-1"),
        );
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["eventCode"], "capture_downloaded");
        assert_eq!(value["target"]["id"], "sim-1");
        assert!(value["taskId"].is_null());
        assert!(
            value["parameters"]
                .as_object()
                .is_some_and(|value| value.is_empty())
        );
    }

    #[test]
    fn runtime_event_validation_rejects_oversized_or_non_hex_payloads() {
        let mut event = EventRequest {
            schema_version: 1,
            event_id: Uuid::now_v7().to_string(),
            instance_id: "instance-1".to_string(),
            endpoint_id: "main".to_string(),
            event_type: "connection".to_string(),
            summary: "client connected".to_string(),
            client_ip: "192.0.2.1".to_string(),
            client_port: 12345,
            payload_hex: Some("00ff".to_string()),
            metadata: serde_json::json!({"protocol": "http"}),
            timestamp: Some("2026-08-11T00:00:00Z".to_string()),
        };
        assert!(validate_runtime_event(&event).is_ok());
        event.payload_hex = Some("not-hex".to_string());
        assert!(validate_runtime_event(&event).is_err());
    }
}
