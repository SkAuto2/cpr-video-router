//! 管理页面注册与路由处理：有界并发读取 OpenAI 账号与本地额度快照、有界并发探测视频权限、
//! 展示与解除视频熔断冷却、健康异常预警、保存视频白名单、展示终态关联路由决策日志

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::{
        data::QuotaDetails,
        host::{AuthRuntimeAccount, LogLevel},
        management::{
            ManagementPage, ManagementRegistration, ManagementRequest, ManagementResource,
            ManagementResponse, ManagementRoute,
        },
    },
    client::{HostClient, TypedCall, TypedReply},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::{sync::Semaphore, task::JoinSet};

use crate::{
    App,
    breaker::CooldownView,
    config::{
        EmptyAllowlistBehavior, FallbackWhenNoVideoCandidate, PersistedPolicy, PolicySource,
        RoutingPolicy, STATE_KEY, STATE_NAMESPACE, now_unix_ms, sanitize_account_ids,
    },
    host,
    probe::{self, ProbeRecord, ProbeStatus},
    scheduler::{DecisionLogEntry, MetricsSnapshot},
};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_PROBE_BATCH: usize = 32;
const PROBE_CONCURRENCY: usize = 4;
const FACTS_CONCURRENCY: usize = 8;
const MAX_DISPLAY_QUOTA_WINDOWS: usize = 3;
const JSON_CONTENT_TYPE: &str = "application/json";

#[must_use]
pub fn registration() -> ManagementRegistration {
    ManagementRegistration {
        routes: vec![
            ManagementRoute {
                method: "GET".to_owned(),
                path: "api/state".to_owned(),
                request_content_types: Vec::new(),
                response_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
            },
            ManagementRoute {
                method: "POST".to_owned(),
                path: "api/policy".to_owned(),
                request_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
                response_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
            },
            ManagementRoute {
                method: "POST".to_owned(),
                path: "api/probe".to_owned(),
                request_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
                response_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
            },
            ManagementRoute {
                method: "POST".to_owned(),
                path: "api/cooldowns/clear".to_owned(),
                request_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
                response_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
            },
            ManagementRoute {
                method: "POST".to_owned(),
                path: "api/stats/reset".to_owned(),
                request_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
                response_content_types: vec![JSON_CONTENT_TYPE.to_owned()],
            },
        ],
        resources: [
            "web/index.html",
            "web/app.css",
            "web/app.js",
            "assets/icon.svg",
        ]
        .into_iter()
        .map(|path| ManagementResource {
            path: path.to_owned(),
            public: false,
        })
        .collect(),
        pages: vec![ManagementPage {
            id: "video-routing".to_owned(),
            title: "视频账号路由".to_owned(),
            description: Some(
                "单 Key 零分组，并发探测支持视频的 OpenAI OAuth 账号、终态耗时监控、自动熔断与 cpr-sense-mcp 配置导出"
                    .to_owned(),
            ),
            entry: "web/index.html".to_owned(),
            icon: Some("assets/icon.svg".to_owned()),
        }],
        callbacks: Vec::new(),
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct QuotaWindowView {
    label: String,
    used_percent: Option<f64>,
    reset_at_ms: Option<i64>,
    limit_reached: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct QuotaSummaryView {
    observed_at_ms: Option<i64>,
    limit_reached: bool,
    windows: Vec<QuotaWindowView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum AlertSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthAlert {
    severity: AlertSeverity,
    message: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountView {
    account_id: String,
    name: String,
    email: Option<String>,
    plan_type: Option<String>,
    authentication_kind: String,
    is_oauth: bool,
    enabled: bool,
    credential_state: String,
    video_enabled: bool,
    quota: Option<QuotaSummaryView>,
    probe: Option<ProbeRecord>,
    cooldown: Option<CooldownView>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyView {
    video_account_ids: Vec<String>,
    empty_allowlist_behavior: EmptyAllowlistBehavior,
    fallback_when_no_video_candidate: FallbackWhenNoVideoCandidate,
    updated_at_ms: Option<u64>,
    source: PolicySource,
    state_version: Option<u64>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AutomationView {
    circuit_breaker_minutes: u32,
    auto_probe_new_accounts: bool,
    auto_enable_probed_accounts: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StateResponse {
    accounts: Vec<AccountView>,
    stale_video_account_ids: Vec<String>,
    alerts: Vec<HealthAlert>,
    active_cooldown_count: usize,
    automation: AutomationView,
    policy: PolicyView,
    stats: MetricsSnapshot,
    recent_decisions: Vec<DecisionLogEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SavePolicyRequest {
    video_account_ids: Vec<String>,
    empty_allowlist_behavior: EmptyAllowlistBehavior,
    fallback_when_no_video_candidate: FallbackWhenNoVideoCandidate,
    #[serde(default)]
    expected_version: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProbeAccountsRequest {
    account_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClearCooldownRequest {
    #[serde(default)]
    account_id: Option<String>,
}

/// 管理路由统一入口
///
/// # Errors
/// 仅在编码失败等不可恢复场景返回 `PluginFault`
pub async fn handle(
    app: &App,
    call: TypedCall<ManagementRequest>,
) -> Result<TypedReply<ManagementResponse>, PluginFault> {
    if call.payload.len() > MAX_BODY_BYTES {
        return json_reply(413, &json!({ "error": "请求正文超出大小限制" }));
    }

    match (call.request.method.as_str(), call.request.path.as_str()) {
        ("GET", "api/state") => handle_get_state(app, &call).await,
        ("POST", "api/policy") => handle_save_policy(app, &call).await,
        ("POST", "api/probe") => handle_probe(app, &call).await,
        ("POST", "api/cooldowns/clear") => handle_clear_cooldown(app, &call).await,
        ("POST", "api/stats/reset") => {
            app.metrics.reset();
            app.decision_log.clear();
            json_reply(
                200,
                &json!({
                    "stats": app.metrics.snapshot(),
                    "recentDecisions": app.decision_log.snapshot(),
                }),
            )
        }
        _ => json_reply(404, &json!({ "error": "未找到对应的管理接口" })),
    }
}

async fn handle_get_state(
    app: &App,
    call: &TypedCall<ManagementRequest>,
) -> Result<TypedReply<ManagementResponse>, PluginFault> {
    let policy = match app.refresh_policy(&call.host).await {
        Ok(policy) => policy,
        Err(fault) => {
            return json_reply(
                502,
                &json!({ "error": format!("读取插件状态失败：{}", fault.message) }),
            );
        }
    };
    let accounts = match host::list_openai_accounts(&call.host).await {
        Ok(accounts) => accounts,
        Err(fault) => {
            return json_reply(
                502,
                &json!({ "error": format!("读取 OpenAI 账号列表失败：{}", fault.message) }),
            );
        }
    };
    let body = build_state_response(app, &call.host, accounts, &policy).await;
    json_reply(200, &body)
}

async fn handle_save_policy(
    app: &App,
    call: &TypedCall<ManagementRequest>,
) -> Result<TypedReply<ManagementResponse>, PluginFault> {
    let req: SavePolicyRequest = match serde_json::from_slice(&call.payload) {
        Ok(req) => req,
        Err(_) => return json_reply(400, &json!({ "error": "请求 JSON 格式无效" })),
    };

    let sanitized_ids = match sanitize_account_ids(req.video_account_ids) {
        Ok(ids) => ids,
        Err(msg) => return json_reply(400, &json!({ "error": msg })),
    };

    let accounts = match host::list_openai_accounts(&call.host).await {
        Ok(accounts) => accounts,
        Err(fault) => {
            return json_reply(
                502,
                &json!({ "error": format!("校验账号列表失败：{}", fault.message) }),
            );
        }
    };

    let oauth_ids: BTreeSet<&str> = accounts
        .iter()
        .filter(|account| is_oauth_account(account))
        .map(|account| account.account_id.as_str())
        .collect();
    if let Some(invalid_id) = sanitized_ids
        .iter()
        .find(|id| !oauth_ids.contains(id.as_str()))
    {
        return json_reply(
            400,
            &json!({
                "error": format!("账号 {invalid_id} 不存在或不是 OpenAI OAuth 账号，无法用于视频理解")
            }),
        );
    }

    let persisted = PersistedPolicy {
        video_account_ids: sanitized_ids,
        empty_allowlist_behavior: req.empty_allowlist_behavior,
        fallback_when_no_video_candidate: req.fallback_when_no_video_candidate,
        updated_at_ms: Some(now_unix_ms()),
    };
    let value = serde_json::to_value(&persisted)
        .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to serialize policy state"))?;

    let new_version = match host::state_put(
        &call.host,
        STATE_NAMESPACE,
        STATE_KEY,
        value,
        req.expected_version,
    )
    .await
    {
        Ok(version) => version,
        Err(fault) if fault.code == ErrorCode::Conflict => {
            return json_reply(
                409,
                &json!({ "error": "配置已被其他会话修改，请刷新页面后重试" }),
            );
        }
        Err(fault) => {
            return json_reply(
                502,
                &json!({ "error": format!("保存状态失败：{}", fault.message) }),
            );
        }
    };

    let policy = RoutingPolicy::from_persisted(persisted, new_version);
    app.store_cached_policy(policy.clone()).await;

    host::log(
        &call.host,
        "video_router.policy_saved",
        LogLevel::Info,
        json!({
            "video_account_count": policy.video_account_ids.len(),
            "state_version": new_version,
        }),
    )
    .await;

    let body = build_state_response(app, &call.host, accounts, &policy).await;
    json_reply(200, &body)
}

async fn handle_probe(
    app: &App,
    call: &TypedCall<ManagementRequest>,
) -> Result<TypedReply<ManagementResponse>, PluginFault> {
    let req: ProbeAccountsRequest = match serde_json::from_slice(&call.payload) {
        Ok(req) => req,
        Err(_) => return json_reply(400, &json!({ "error": "请求 JSON 格式无效" })),
    };

    let ids = match sanitize_account_ids(req.account_ids) {
        Ok(ids) => ids,
        Err(msg) => return json_reply(400, &json!({ "error": msg })),
    };
    if ids.is_empty() {
        return json_reply(400, &json!({ "error": "请至少选择 1 个要探测的账号" }));
    }
    if ids.len() > MAX_PROBE_BATCH {
        return json_reply(
            400,
            &json!({ "error": format!("单次最多探测 {MAX_PROBE_BATCH} 个账号") }),
        );
    }

    // 有界并发探测（上限 4 并发），5 个账号约 2 秒一次跑完
    let semaphore = Arc::new(Semaphore::new(PROBE_CONCURRENCY));
    let mut join_set = JoinSet::new();
    for account_id in ids.clone() {
        let sem = Arc::clone(&semaphore);
        let host_client = call.host.clone();
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let result = probe::probe_and_save(&host_client, &account_id).await;
            (account_id, result)
        });
    }

    let mut results = BTreeMap::new();
    let mut supported_count = 0usize;
    while let Some(joined) = join_set.join_next().await {
        if let Ok((account_id, result)) = joined {
            if result.status == ProbeStatus::Supported {
                supported_count += 1;
                // 探测确认支持视频时顺手清除该号可能残留的旧熔断冷却
                app.breaker.clear(Some(&account_id));
            }
            results.insert(account_id, result);
        }
    }

    host::log(
        &call.host,
        "video_router.probe_completed",
        LogLevel::Info,
        json!({
            "probed_count": ids.len(),
            "supported_count": supported_count,
        }),
    )
    .await;

    let policy = app
        .refresh_policy(&call.host)
        .await
        .unwrap_or_else(|_| app.bootstrap.as_policy());
    let accounts = host::list_openai_accounts(&call.host)
        .await
        .unwrap_or_default();
    let state = build_state_response(app, &call.host, accounts, &policy).await;

    json_reply(
        200,
        &json!({
            "results": results,
            "state": state,
        }),
    )
}

async fn handle_clear_cooldown(
    app: &App,
    call: &TypedCall<ManagementRequest>,
) -> Result<TypedReply<ManagementResponse>, PluginFault> {
    let req: ClearCooldownRequest = match serde_json::from_slice(&call.payload) {
        Ok(req) => req,
        Err(_) => return json_reply(400, &json!({ "error": "请求 JSON 格式无效" })),
    };
    app.breaker.clear(req.account_id.as_deref());

    let policy = app
        .refresh_policy(&call.host)
        .await
        .unwrap_or_else(|_| app.bootstrap.as_policy());
    let accounts = host::list_openai_accounts(&call.host)
        .await
        .unwrap_or_default();
    let state = build_state_response(app, &call.host, accounts, &policy).await;
    json_reply(200, &state)
}

fn is_oauth_account(account: &AuthRuntimeAccount) -> bool {
    account.authentication_kind.eq_ignore_ascii_case("oauth")
}

fn summarize_quota(details: QuotaDetails) -> QuotaSummaryView {
    let windows = details
        .windows
        .into_iter()
        .take(MAX_DISPLAY_QUOTA_WINDOWS)
        .map(|w| QuotaWindowView {
            label: if w.label.trim().is_empty() {
                w.key
            } else {
                w.label
            },
            used_percent: w.used_percent,
            reset_at_ms: w.reset_at_ms,
            limit_reached: w.limit_reached,
        })
        .collect();
    QuotaSummaryView {
        observed_at_ms: details.observed_at_ms,
        limit_reached: details.limit_reached,
        windows,
    }
}

fn evaluate_alerts(accounts: &[AccountView], policy: &RoutingPolicy) -> Vec<HealthAlert> {
    if policy.video_account_ids.is_empty() {
        return Vec::new();
    }
    let selected: Vec<&AccountView> = accounts.iter().filter(|a| a.video_enabled).collect();
    if selected.is_empty() {
        return vec![HealthAlert {
            severity: AlertSeverity::Error,
            message: "当前已保存的视频账号在 CPRS 中均不存在，视频请求无法命中有效视频号，请重新勾选并保存。"
                .to_owned(),
        }];
    }

    let mut healthy_count = 0usize;
    let mut problems = Vec::new();
    for acct in &selected {
        let cred_bad = matches!(
            acct.credential_state.as_str(),
            "expired" | "invalid" | "banned"
        );
        let quota_exhausted = acct.quota.as_ref().is_some_and(|q| q.limit_reached);
        let probe_unsupported = acct
            .probe
            .as_ref()
            .is_some_and(|p| p.status == ProbeStatus::Unsupported);

        if !acct.enabled {
            problems.push(format!("{} 已停用", acct.name));
        } else if cred_bad {
            problems.push(format!(
                "{} 凭据异常（{}）",
                acct.name, acct.credential_state
            ));
        } else if quota_exhausted {
            problems.push(format!("{} 额度已触顶", acct.name));
        } else if let Some(cd) = &acct.cooldown {
            problems.push(format!("{} 视频熔断冷却中（{}）", acct.name, cd.reason));
        } else if probe_unsupported {
            problems.push(format!("{} 最近探测为不支持视频", acct.name));
        } else {
            healthy_count += 1;
        }
    }

    if problems.is_empty() {
        return Vec::new();
    }
    if healthy_count == 0 {
        vec![HealthAlert {
            severity: AlertSeverity::Error,
            message: format!(
                "所有已勾选的视频账号当前均存在异常或处于冷却（{}）！若仅单视频号处于熔断冷却，调度器将保留单号保底探测恢复。",
                problems.join("；")
            ),
        }]
    } else {
        vec![HealthAlert {
            severity: AlertSeverity::Warning,
            message: format!(
                "部分已勾选视频账号异常或冷却中（{}），已自动故障切换至其余 {healthy_count} 个健康视频账号。",
                problems.join("；")
            ),
        }]
    }
}

async fn build_state_response(
    app: &App,
    host_client: &HostClient,
    mut accounts: Vec<AuthRuntimeAccount>,
    policy: &RoutingPolicy,
) -> StateResponse {
    accounts.sort_by(|left, right| {
        let left_oauth = is_oauth_account(left);
        let right_oauth = is_oauth_account(right);
        right_oauth
            .cmp(&left_oauth)
            .then_with(|| right.enabled.cmp(&left.enabled))
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.account_id.cmp(&right.account_id))
    });

    let known_ids: BTreeSet<&str> = accounts.iter().map(|a| a.account_id.as_str()).collect();
    let stale_video_account_ids = policy
        .video_account_ids
        .iter()
        .filter(|id| !known_ids.contains(id.as_str()))
        .cloned()
        .collect();

    // 有界并发读取所有 OAuth 账号的本地缓存额度与已保存探测记录
    let semaphore = Arc::new(Semaphore::new(FACTS_CONCURRENCY));
    let mut join_set = JoinSet::new();
    for account in &accounts {
        if !is_oauth_account(account) {
            continue;
        }
        let sem = Arc::clone(&semaphore);
        let hc = host_client.clone();
        let id = account.account_id.clone();
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let (quota, probe) = tokio::join!(
                host::quota_details_optional(&hc, &id),
                probe::load_probe_record(&hc, &id),
            );
            (id, quota.map(summarize_quota), probe)
        });
    }

    let mut facts_map: BTreeMap<String, (Option<QuotaSummaryView>, Option<ProbeRecord>)> =
        BTreeMap::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok((id, quota, probe)) = joined {
            facts_map.insert(id, (quota, probe));
        }
    }

    let mut cooldowns = app.breaker.active_cooldowns(now_unix_ms());
    let active_cooldown_count = cooldowns.len();

    let mut views = Vec::with_capacity(accounts.len());
    for account in accounts {
        let is_oauth = is_oauth_account(&account);
        let video_enabled = policy.video_account_ids.contains(&account.account_id);
        let (quota, probe) = facts_map
            .remove(&account.account_id)
            .unwrap_or((None, None));
        let cooldown = cooldowns.remove(&account.account_id);
        views.push(AccountView {
            account_id: account.account_id,
            name: account.name,
            email: account.email,
            plan_type: account.plan_type,
            authentication_kind: account.authentication_kind,
            is_oauth,
            enabled: account.enabled,
            credential_state: account.credential_state,
            video_enabled,
            quota,
            probe,
            cooldown,
        });
    }

    let alerts = evaluate_alerts(&views, policy);

    StateResponse {
        accounts: views,
        stale_video_account_ids,
        alerts,
        active_cooldown_count,
        automation: AutomationView {
            circuit_breaker_minutes: app.bootstrap.circuit_breaker_minutes,
            auto_probe_new_accounts: app.bootstrap.auto_probe_new_accounts,
            auto_enable_probed_accounts: app.bootstrap.auto_enable_probed_accounts,
        },
        policy: PolicyView {
            video_account_ids: policy.sorted_ids(),
            empty_allowlist_behavior: policy.empty_allowlist_behavior,
            fallback_when_no_video_candidate: policy.fallback_when_no_video_candidate,
            updated_at_ms: policy.updated_at_ms,
            source: policy.source,
            state_version: policy.state_version,
        },
        stats: app.metrics.snapshot(),
        recent_decisions: app.decision_log.snapshot(),
    }
}

fn json_reply<T: Serialize>(
    status: u16,
    body: &T,
) -> Result<TypedReply<ManagementResponse>, PluginFault> {
    let payload = serde_json::to_vec(body)
        .map_err(|_| PluginFault::new(ErrorCode::Fault, "failed to encode management JSON"))?;
    Ok(TypedReply::new(ManagementResponse {
        status,
        content_type: JSON_CONTENT_TYPE.to_owned(),
        headers: Vec::new(),
    })
    .with_payload(payload))
}
