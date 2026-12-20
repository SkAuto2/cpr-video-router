//! 仅作用于视频路由的账号级自动熔断冷却器（不影响普通 `/v1/responses` 对话调度）

use std::{collections::BTreeMap, sync::Mutex};

use serde::Serialize;

const CONSECUTIVE_FAILURE_THRESHOLD: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CooldownView {
    pub account_id: String,
    pub until_ms: u64,
    pub reason: String,
    pub consecutive_failures: u32,
}

#[derive(Debug, Default, Clone)]
struct BreakerEntry {
    consecutive_failures: u32,
    cooldown_until_ms: Option<u64>,
    reason: Option<String>,
}

#[derive(Debug, Default)]
pub struct VideoCircuitBreaker {
    entries: Mutex<BTreeMap<String, BreakerEntry>>,
}

impl VideoCircuitBreaker {
    /// 视频请求成功完成时清零连续失败并自动解除该账号的熔断冷却
    pub fn record_success(&self, account_id: &str) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(account_id);
    }

    /// 视频请求失败时累计错误并按规则触发冷却；客户端参数错误（400）不计入账号故障
    pub fn record_failure(
        &self,
        account_id: &str,
        upstream_status: Option<u16>,
        client_status: Option<u16>,
        error_code: Option<&str>,
        cooldown_minutes: u32,
        now_ms: u64,
    ) -> Option<CooldownView> {
        if cooldown_minutes == 0 {
            return None;
        }
        // 客户端自身参数错误（如 invalid_video_request / video_file_unavailable）不惩罚账号
        if matches!(
            error_code,
            Some("invalid_video_request" | "video_file_unavailable" | "request_too_large")
        ) || (upstream_status.is_none() && client_status == Some(400))
        {
            return None;
        }

        let immediate_auth_denial = matches!(upstream_status, Some(401 | 403))
            || error_code.is_some_and(|code| {
                let lower = code.to_ascii_lowercase();
                lower.contains("unauthorized")
                    || lower.contains("forbidden")
                    || lower.contains("permission")
            });

        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry(account_id.to_owned()).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);

        if !immediate_auth_denial && entry.consecutive_failures < CONSECUTIVE_FAILURE_THRESHOLD {
            return None;
        }

        let duration_ms = u64::from(cooldown_minutes).saturating_mul(60_000);
        let until_ms = now_ms.saturating_add(duration_ms);
        let reason = if let Some(status) = upstream_status {
            if immediate_auth_denial {
                format!("视频端点返回 HTTP {status}（无权限或未授权）")
            } else {
                format!(
                    "视频端点连续 {} 次失败（最近 HTTP {status}）",
                    entry.consecutive_failures
                )
            }
        } else if let Some(code) = error_code {
            format!(
                "视频端点连续 {} 次失败（{code}）",
                entry.consecutive_failures
            )
        } else {
            format!("视频端点连续 {} 次失败", entry.consecutive_failures)
        };

        entry.cooldown_until_ms = Some(until_ms);
        entry.reason = Some(reason.clone());

        Some(CooldownView {
            account_id: account_id.to_owned(),
            until_ms,
            reason,
            consecutive_failures: entry.consecutive_failures,
        })
    }

    /// 返回当前仍在冷却期内的所有账号快照（同时自动清理已到期项）
    #[must_use]
    pub fn active_cooldowns(&self, now_ms: u64) -> BTreeMap<String, CooldownView> {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = BTreeMap::new();
        guard.retain(|account_id, entry| {
            if let Some(until_ms) = entry.cooldown_until_ms {
                if until_ms <= now_ms {
                    return false;
                }
                out.insert(
                    account_id.clone(),
                    CooldownView {
                        account_id: account_id.clone(),
                        until_ms,
                        reason: entry
                            .reason
                            .clone()
                            .unwrap_or_else(|| "视频请求失败冷却中".to_owned()),
                        consecutive_failures: entry.consecutive_failures,
                    },
                );
            }
            true
        });
        out
    }

    /// 手动解除单个账号或全部账号的视频熔断冷却
    pub fn clear(&self, account_id: Option<&str>) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match account_id {
            Some(id) => {
                guard.remove(id);
            }
            None => guard.clear(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::VideoCircuitBreaker;

    #[test]
    fn trips_immediately_on_403_and_clears_on_success_or_expiry() {
        let breaker = VideoCircuitBreaker::default();
        let now = 1_000_000;

        // 400 invalid_video_request must be ignored
        assert!(
            breaker
                .record_failure(
                    "acct_v1",
                    None,
                    Some(400),
                    Some("invalid_video_request"),
                    20,
                    now,
                )
                .is_none()
        );

        // 403 trips immediately
        let view = breaker
            .record_failure("acct_v1", Some(403), Some(403), None, 20, now)
            .expect("403 trips");
        assert_eq!(view.until_ms, now + 20 * 60_000);
        assert!(
            breaker
                .active_cooldowns(now + 1_000)
                .contains_key("acct_v1")
        );
        assert!(
            !breaker
                .active_cooldowns(now + 21 * 60_000)
                .contains_key("acct_v1")
        );

        // 502 requires 3 consecutive failures, and record_success resets
        assert!(
            breaker
                .record_failure("acct_v2", Some(502), Some(502), None, 10, now)
                .is_none()
        );
        assert!(
            breaker
                .record_failure("acct_v2", Some(502), Some(502), None, 10, now)
                .is_none()
        );
        assert!(
            breaker
                .record_failure("acct_v2", Some(502), Some(502), None, 10, now)
                .is_some()
        );
        breaker.record_success("acct_v2");
        assert!(breaker.active_cooldowns(now + 1_000).is_empty());
    }
}
