//! `maintenance v1` 后台维护：仅在开启 `autoProbeNewAccounts` 时对尚未探测过的
//! 启用态 OpenAI OAuth 新账号执行有界并发视频工具探测，并可按配置自动入池

use std::sync::Arc;

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::host::LogLevel,
    client::{Empty, HostClient, TypedCall, TypedReply},
};
use serde_json::json;
use tokio::{sync::Semaphore, task::JoinSet};

use crate::{
    App,
    config::{PersistedPolicy, RoutingPolicy, STATE_KEY, STATE_NAMESPACE, now_unix_ms},
    host,
    probe::{self, ProbeStatus},
};

const AUTO_PROBE_CONCURRENCY: usize = 3;
const AUTO_PROBE_RETRY_INTERVAL_MS: u64 = 30 * 60 * 1_000;

/// `plugin.reconcile` 幂等入口
///
/// # Errors
/// 宿主账号读取失败时返回错误，供宿主稍后自动重试
pub async fn handle(app: &App, call: TypedCall<Empty>) -> Result<TypedReply<Empty>, PluginFault> {
    if !app.bootstrap.auto_probe_new_accounts {
        return Ok(TypedReply::new(Empty {}));
    }

    let accounts = host::list_openai_accounts(&call.host).await?;
    let now_ms = now_unix_ms();
    let mut candidates = Vec::new();

    for acct in accounts {
        if !acct.enabled || !acct.authentication_kind.eq_ignore_ascii_case("oauth") {
            continue;
        }
        if matches!(
            acct.credential_state.as_str(),
            "expired" | "invalid" | "banned"
        ) {
            continue;
        }
        if !app.should_attempt_auto_probe(&acct.account_id, now_ms, AUTO_PROBE_RETRY_INTERVAL_MS) {
            continue;
        }
        if probe::load_probe_record(&call.host, &acct.account_id)
            .await
            .is_some()
        {
            app.mark_auto_probe_attempted(&acct.account_id, now_ms);
            continue;
        }
        app.mark_auto_probe_attempted(&acct.account_id, now_ms);
        candidates.push(acct.account_id);
    }

    if candidates.is_empty() {
        return Ok(TypedReply::new(Empty {}));
    }

    let semaphore = Arc::new(Semaphore::new(AUTO_PROBE_CONCURRENCY));
    let mut join_set = JoinSet::new();
    for account_id in candidates {
        let sem = Arc::clone(&semaphore);
        let host_client = call.host.clone();
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let record = probe::probe_and_save(&host_client, &account_id).await;
            (account_id, record)
        });
    }

    let mut newly_supported = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok((account_id, record)) = joined
            && record.status == ProbeStatus::Supported
        {
            newly_supported.push(account_id);
        }
    }

    if !newly_supported.is_empty() && app.bootstrap.auto_enable_probed_accounts {
        auto_enable_accounts(app, &call.host, &newly_supported).await;
    }

    Ok(TypedReply::new(Empty {}))
}

async fn auto_enable_accounts(app: &App, host_client: &HostClient, new_ids: &[String]) {
    for _ in 0..3 {
        let Ok(existing) = host::state_get(host_client, STATE_NAMESPACE, STATE_KEY).await else {
            return;
        };
        let (mut current_policy, expected_version) = match existing {
            Some(record) => match serde_json::from_value::<PersistedPolicy>(record.value) {
                Ok(persisted) => (
                    RoutingPolicy::from_persisted(persisted, record.version),
                    Some(record.version),
                ),
                Err(_) => (app.bootstrap.as_policy(), Some(record.version)),
            },
            None => (app.bootstrap.as_policy(), None),
        };

        let mut changed = false;
        for id in new_ids {
            if current_policy.video_account_ids.insert(id.clone()) {
                changed = true;
            }
        }
        if !changed {
            return;
        }

        let persisted = PersistedPolicy {
            video_account_ids: current_policy.sorted_ids(),
            empty_allowlist_behavior: current_policy.empty_allowlist_behavior,
            fallback_when_no_video_candidate: current_policy.fallback_when_no_video_candidate,
            updated_at_ms: Some(now_unix_ms()),
        };
        let Ok(value) = serde_json::to_value(&persisted) else {
            return;
        };
        match host::state_put(
            host_client,
            STATE_NAMESPACE,
            STATE_KEY,
            value,
            expected_version,
        )
        .await
        {
            Ok(ver) => {
                let updated = RoutingPolicy::from_persisted(persisted, ver);
                app.store_cached_policy(updated).await;
                host::log(
                    host_client,
                    "video_router.auto_enabled_accounts",
                    LogLevel::Info,
                    json!({
                        "added_count": new_ids.len(),
                        "state_version": ver,
                    }),
                )
                .await;
                return;
            }
            Err(fault) if fault.code == ErrorCode::Conflict => continue,
            Err(_) => return,
        }
    }
}
