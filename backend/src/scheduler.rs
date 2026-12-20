//! 视频端点识别、账号调度裁决（含熔断自动切换与单号保底恢复）、会话内原子统计与终态关联决策日志

use std::{
    cmp::Reverse,
    collections::{BTreeMap, VecDeque},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use gateway_plugin_sdk::{
    PluginFault,
    call::policy::{
        AccountScheduleCandidate, AccountScheduleDecision, AccountScheduleRequest,
        AccountScheduleRole,
    },
    client::{TypedCall, TypedReply},
};
use serde::Serialize;

use crate::{
    App,
    breaker::CooldownView,
    config::{EmptyAllowlistBehavior, FallbackWhenNoVideoCandidate, RoutingPolicy, now_unix_ms},
};

const VIDEO_FILES_PATH: &str = "/v1/openai/backend-api/files";
const VIDEO_FILES_PREFIX: &str = "/v1/openai/backend-api/files/";
const VIDEO_UPLOADED_SUFFIX: &str = "/uploaded";
const VIDEO_MCP_PATH: &str = "/v1/openai/backend-api/ps/mcp";
const MAX_DECISION_LOG_ENTRIES: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoEndpointKind {
    Files,
    Uploaded,
    PsMcp,
}

impl VideoEndpointKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Uploaded => "uploaded",
            Self::PsMcp => "ps/mcp",
        }
    }
}

/// 单条脱敏视频路由记录（由调度器创建，随后由 `observer v2` 回填最终结果、状态码与耗时）
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionLogEntry {
    pub request_id: String,
    pub timestamp_ms: u64,
    pub endpoint: &'static str,
    pub model: Option<String>,
    pub decision: &'static str,
    pub total_candidates: usize,
    pub video_candidate_ids: Vec<String>,
    pub available_video_count: usize,
    pub selected_account_id: Option<String>,
    pub outcome: &'static str,
    pub latency_ms: Option<u64>,
    pub status_code: Option<u16>,
    pub error_code: Option<String>,
}

pub struct DecisionCompletion {
    pub request_id: String,
    pub endpoint_fallback: &'static str,
    pub requested_model: Option<String>,
    pub completed_at_ms: u64,
    pub outcome: &'static str,
    pub latency_ms: Option<u64>,
    pub status_code: Option<u16>,
    pub error_code: Option<String>,
    pub account_id: Option<String>,
}

/// 进程内有界环形决策日志
#[derive(Debug, Default)]
pub struct DecisionLog {
    entries: Mutex<VecDeque<DecisionLogEntry>>,
}

impl DecisionLog {
    pub fn push(&self, entry: DecisionLogEntry) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard
            .iter_mut()
            .find(|item| item.request_id == entry.request_id)
        {
            // 同一次请求重试换号时更新最新调度动作
            existing.decision = entry.decision;
            existing.total_candidates = entry.total_candidates;
            existing.video_candidate_ids = entry.video_candidate_ids;
            existing.available_video_count = entry.available_video_count;
            existing.selected_account_id = entry.selected_account_id;
            return;
        }
        if guard.len() >= MAX_DECISION_LOG_ENTRIES {
            guard.pop_back();
        }
        guard.push_front(entry);
    }

    #[must_use]
    pub fn has_request(&self, request_id: &str) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|item| item.request_id == request_id)
    }

    pub fn complete(&self, update: DecisionCompletion) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard
            .iter_mut()
            .find(|item| item.request_id == update.request_id)
        {
            entry.outcome = update.outcome;
            entry.latency_ms = update.latency_ms;
            entry.status_code = update.status_code;
            entry.error_code = update.error_code;
            if let Some(acct) = update.account_id {
                entry.selected_account_id = Some(acct);
            }
            return;
        }
        // 未经过选号即被宿主提前拒绝的视频请求也记录下来方便排障
        if guard.len() >= MAX_DECISION_LOG_ENTRIES {
            guard.pop_back();
        }
        guard.push_front(DecisionLogEntry {
            request_id: update.request_id,
            timestamp_ms: update.completed_at_ms,
            endpoint: update.endpoint_fallback,
            model: update.requested_model,
            decision: "host_pre_schedule",
            total_candidates: 0,
            video_candidate_ids: Vec::new(),
            available_video_count: 0,
            selected_account_id: update.account_id,
            outcome: update.outcome,
            latency_ms: update.latency_ms,
            status_code: update.status_code,
            error_code: update.error_code,
        });
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<DecisionLogEntry> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

/// 会话内的轻量路由计数（不保存任何请求内容、密钥或路径明文）
#[derive(Debug, Default)]
pub struct Metrics {
    non_video_delegated: AtomicU64,
    video_routed: AtomicU64,
    video_pinned_delegated: AtomicU64,
    video_follow_only_overridden: AtomicU64,
    video_failover_routed: AtomicU64,
    video_filtered_no_candidate: AtomicU64,
    video_empty_delegated: AtomicU64,
    video_rejected: AtomicU64,
    state_load_errors: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricsSnapshot {
    pub non_video_delegated: u64,
    pub video_routed: u64,
    pub video_pinned_delegated: u64,
    pub video_follow_only_overridden: u64,
    pub video_failover_routed: u64,
    pub video_filtered_no_candidate: u64,
    pub video_empty_delegated: u64,
    pub video_rejected: u64,
    pub state_load_errors: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    VideoRouted,
    VideoFailoverRouted,
    VideoAllAllowedDelegated,
    VideoPinnedDelegate,
    VideoFollowOnlyOverridePick,
    VideoFilteredNoCandidate,
    VideoEmptyDelegate,
    VideoNoCandidateDelegate,
    VideoRejected,
}

impl DecisionKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::VideoRouted => "filtered_to_video",
            Self::VideoFailoverRouted => "failover_to_healthy_video",
            Self::VideoAllAllowedDelegated => "all_video_delegated",
            Self::VideoPinnedDelegate => "pinned_delegate",
            Self::VideoFollowOnlyOverridePick => "follow_only_pick",
            Self::VideoFilteredNoCandidate => "filtered_no_video_candidate",
            Self::VideoEmptyDelegate => "empty_allowlist_delegated",
            Self::VideoNoCandidateDelegate => "no_video_candidate_delegated",
            Self::VideoRejected => "rejected",
        }
    }
}

impl Metrics {
    pub fn record_non_video(&self) {
        self.non_video_delegated.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_state_load_error(&self) {
        self.state_load_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_video(&self, kind: DecisionKind) {
        match kind {
            DecisionKind::VideoRouted | DecisionKind::VideoAllAllowedDelegated => {
                self.video_routed.fetch_add(1, Ordering::Relaxed);
            }
            DecisionKind::VideoFailoverRouted => {
                self.video_routed.fetch_add(1, Ordering::Relaxed);
                self.video_failover_routed.fetch_add(1, Ordering::Relaxed);
            }
            DecisionKind::VideoPinnedDelegate => {
                self.video_pinned_delegated.fetch_add(1, Ordering::Relaxed);
            }
            DecisionKind::VideoFollowOnlyOverridePick => {
                self.video_routed.fetch_add(1, Ordering::Relaxed);
                self.video_follow_only_overridden
                    .fetch_add(1, Ordering::Relaxed);
            }
            DecisionKind::VideoFilteredNoCandidate => {
                self.video_filtered_no_candidate
                    .fetch_add(1, Ordering::Relaxed);
            }
            DecisionKind::VideoEmptyDelegate | DecisionKind::VideoNoCandidateDelegate => {
                self.video_empty_delegated.fetch_add(1, Ordering::Relaxed);
            }
            DecisionKind::VideoRejected => {
                self.video_rejected.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            non_video_delegated: self.non_video_delegated.load(Ordering::Relaxed),
            video_routed: self.video_routed.load(Ordering::Relaxed),
            video_pinned_delegated: self.video_pinned_delegated.load(Ordering::Relaxed),
            video_follow_only_overridden: self.video_follow_only_overridden.load(Ordering::Relaxed),
            video_failover_routed: self.video_failover_routed.load(Ordering::Relaxed),
            video_filtered_no_candidate: self.video_filtered_no_candidate.load(Ordering::Relaxed),
            video_empty_delegated: self.video_empty_delegated.load(Ordering::Relaxed),
            video_rejected: self.video_rejected.load(Ordering::Relaxed),
            state_load_errors: self.state_load_errors.load(Ordering::Relaxed),
        }
    }

    pub fn reset(&self) {
        self.non_video_delegated.store(0, Ordering::Relaxed);
        self.video_routed.store(0, Ordering::Relaxed);
        self.video_pinned_delegated.store(0, Ordering::Relaxed);
        self.video_follow_only_overridden
            .store(0, Ordering::Relaxed);
        self.video_failover_routed.store(0, Ordering::Relaxed);
        self.video_filtered_no_candidate.store(0, Ordering::Relaxed);
        self.video_empty_delegated.store(0, Ordering::Relaxed);
        self.video_rejected.store(0, Ordering::Relaxed);
        self.state_load_errors.store(0, Ordering::Relaxed);
    }
}

/// 识别并分类 CPRS 的 OpenAI 视频理解端点
#[must_use]
pub fn classify_video_uri(uri: &str) -> Option<VideoEndpointKind> {
    let path = uri.split('?').next().unwrap_or(uri);
    let path = path.strip_suffix('/').unwrap_or(path);
    if path == VIDEO_FILES_PATH {
        return Some(VideoEndpointKind::Files);
    }
    if path == VIDEO_MCP_PATH {
        return Some(VideoEndpointKind::PsMcp);
    }
    if path
        .strip_prefix(VIDEO_FILES_PREFIX)
        .and_then(|rest| rest.strip_suffix(VIDEO_UPLOADED_SUFFIX))
        .is_some_and(|file_id| !file_id.is_empty() && !file_id.contains('/'))
    {
        return Some(VideoEndpointKind::Uploaded);
    }
    None
}

#[must_use]
pub fn is_video_uri(uri: &str) -> bool {
    classify_video_uri(uri).is_some()
}

/// 针对已命中的视频请求，结合候选集合、白名单与熔断状态生成宿主合规裁决
#[must_use]
pub fn decide_for_video(
    candidates: &[AccountScheduleCandidate],
    policy: &RoutingPolicy,
    cooldowns: &BTreeMap<String, CooldownView>,
) -> (AccountScheduleDecision, DecisionKind) {
    // 1. 上传确认与 tools/call 已由宿主 Pinned 到文件归属账号，直接放行避免破坏文件归属
    if candidates
        .iter()
        .any(|candidate| candidate.role == AccountScheduleRole::Pinned)
    {
        return (
            AccountScheduleDecision::Delegate,
            DecisionKind::VideoPinnedDelegate,
        );
    }

    // 2. 尚未配置任何视频账号
    if policy.video_account_ids.is_empty() {
        return match policy.empty_allowlist_behavior {
            EmptyAllowlistBehavior::Delegate => (
                AccountScheduleDecision::Delegate,
                DecisionKind::VideoEmptyDelegate,
            ),
            EmptyAllowlistBehavior::Reject => {
                (AccountScheduleDecision::Reject, DecisionKind::VideoRejected)
            }
        };
    }

    // 3. 将本轮候选拆分为：健康视频号、熔断冷却中的视频号、非视频号
    let mut healthy_allowed = Vec::new();
    let mut cooled_allowed = Vec::new();
    let mut disallowed_ids = Vec::new();
    for candidate in candidates {
        if policy.video_account_ids.contains(&candidate.account_id) {
            if cooldowns.contains_key(&candidate.account_id) {
                cooled_allowed.push(candidate);
            } else {
                healthy_allowed.push(candidate);
            }
        } else {
            disallowed_ids.push(candidate.account_id.clone());
        }
    }

    // 4. 当前候选池里没有任何已勾选的视频账号
    if healthy_allowed.is_empty() && cooled_allowed.is_empty() {
        return match policy.fallback_when_no_video_candidate {
            FallbackWhenNoVideoCandidate::Delegate => (
                AccountScheduleDecision::Delegate,
                DecisionKind::VideoNoCandidateDelegate,
            ),
            FallbackWhenNoVideoCandidate::Filter => {
                if disallowed_ids.is_empty() {
                    (AccountScheduleDecision::Reject, DecisionKind::VideoRejected)
                } else {
                    (
                        AccountScheduleDecision::DelegateFiltered {
                            exclude_account_ids: disallowed_ids,
                        },
                        DecisionKind::VideoFilteredNoCandidate,
                    )
                }
            }
        };
    }

    // 5. 智能熔断故障转移 vs 单号保底探测：
    //    - 若有至少 1 个健康视频号，则把冷却中的视频号一并排掉（自动切流到健康视频号）；
    //    - 若所有候选视频号都在冷却中（如只有 1 个视频号），保留最早到期的那 1 个做探测恢复，避免锁死 20 分钟
    let mut failover_triggered = false;
    let effective_allowed: Vec<&AccountScheduleCandidate> = if !healthy_allowed.is_empty() {
        if !cooled_allowed.is_empty() {
            failover_triggered = true;
            for cooled in &cooled_allowed {
                disallowed_ids.push(cooled.account_id.clone());
            }
        }
        healthy_allowed
    } else {
        cooled_allowed.sort_by_key(|c| {
            cooldowns
                .get(&c.account_id)
                .map_or(u64::MAX, |v| v.until_ms)
        });
        for extra in cooled_allowed.iter().skip(1) {
            disallowed_ids.push(extra.account_id.clone());
        }
        cooled_allowed.into_iter().take(1).collect()
    };

    // 6. 所有候选均处于有效允许集合中，无需过滤
    if disallowed_ids.is_empty() {
        return (
            AccountScheduleDecision::Delegate,
            DecisionKind::VideoAllAllowedDelegated,
        );
    }

    // 7. 若任意将被排除的候选处于 FollowOnly（严格会话跟随），用 Pick 显式覆盖
    let has_excluded_follow_only = candidates.iter().any(|candidate| {
        candidate.role == AccountScheduleRole::FollowOnly
            && disallowed_ids.iter().any(|id| id == &candidate.account_id)
    });
    if has_excluded_follow_only
        && let Some(best) = effective_allowed
            .iter()
            .copied()
            .filter(|candidate| candidate.available)
            .min_by_key(|candidate| {
                (
                    Reverse(candidate.role == AccountScheduleRole::Preferred),
                    candidate.in_flight,
                    Reverse(candidate.quota_remaining_rank.unwrap_or(0)),
                    Reverse(candidate.weight),
                    candidate.account_id.as_str(),
                )
            })
    {
        return (
            AccountScheduleDecision::Pick {
                account_id: best.account_id.clone(),
            },
            DecisionKind::VideoFollowOnlyOverridePick,
        );
    }

    // 8. 常规路径：排除非视频及已熔断视频候选，保留有效视频候选（支持繁忙原生排队）
    let kind = if failover_triggered {
        DecisionKind::VideoFailoverRouted
    } else {
        DecisionKind::VideoRouted
    };
    (
        AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids: disallowed_ids,
        },
        kind,
    )
}

/// `policy.schedule_account` RPC 入口
///
/// # Errors
/// 本处理器对所有合法调度请求均返回有效裁决，不抛出意外故障
pub async fn handle(
    app: &App,
    call: TypedCall<AccountScheduleRequest>,
) -> Result<TypedReply<AccountScheduleDecision>, PluginFault> {
    let endpoint_kind = call
        .context
        .request
        .as_deref()
        .and_then(|request| classify_video_uri(&request.uri));

    let Some(endpoint_kind) = endpoint_kind else {
        app.metrics.record_non_video();
        return Ok(TypedReply::new(AccountScheduleDecision::Delegate));
    };

    let now_ms = now_unix_ms();

    if let Some(pinned) = call
        .request
        .candidates
        .iter()
        .find(|candidate| candidate.role == AccountScheduleRole::Pinned)
    {
        app.metrics.record_video(DecisionKind::VideoPinnedDelegate);
        app.decision_log.push(DecisionLogEntry {
            request_id: call.request.request_id,
            timestamp_ms: now_ms,
            endpoint: endpoint_kind.as_str(),
            model: call.request.model,
            decision: DecisionKind::VideoPinnedDelegate.label(),
            total_candidates: call.request.candidates.len(),
            video_candidate_ids: vec![pinned.account_id.clone()],
            available_video_count: usize::from(pinned.available),
            selected_account_id: Some(pinned.account_id.clone()),
            outcome: "pending",
            latency_ms: None,
            status_code: None,
            error_code: None,
        });
        return Ok(TypedReply::new(AccountScheduleDecision::Delegate));
    }

    let policy = app.active_policy(&call.host).await;
    let cooldowns = app.breaker.active_cooldowns(now_ms);
    let (decision, kind) = decide_for_video(&call.request.candidates, &policy, &cooldowns);
    app.metrics.record_video(kind);

    let excluded_set: std::collections::HashSet<&str> = match &decision {
        AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids,
        } => exclude_account_ids.iter().map(String::as_str).collect(),
        _ => std::collections::HashSet::new(),
    };
    let video_candidate_ids: Vec<String> = call
        .request
        .candidates
        .iter()
        .filter(|c| {
            policy.video_account_ids.contains(&c.account_id)
                && !excluded_set.contains(c.account_id.as_str())
        })
        .map(|c| c.account_id.clone())
        .collect();
    let available_video_count = call
        .request
        .candidates
        .iter()
        .filter(|c| {
            c.available
                && policy.video_account_ids.contains(&c.account_id)
                && !excluded_set.contains(c.account_id.as_str())
        })
        .count();
    let selected_account_id = match &decision {
        AccountScheduleDecision::Pick { account_id } => Some(account_id.clone()),
        _ if video_candidate_ids.len() == 1 => Some(video_candidate_ids[0].clone()),
        _ => None,
    };

    app.decision_log.push(DecisionLogEntry {
        request_id: call.request.request_id,
        timestamp_ms: now_ms,
        endpoint: endpoint_kind.as_str(),
        model: call.request.model,
        decision: kind.label(),
        total_candidates: call.request.candidates.len(),
        video_candidate_ids,
        available_video_count,
        selected_account_id,
        outcome: "pending",
        latency_ms: None,
        status_code: None,
        error_code: None,
    });

    Ok(TypedReply::new(decision))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use gateway_plugin_sdk::call::policy::{
        AccountScheduleCandidate, AccountScheduleDecision, AccountScheduleRole,
    };

    use crate::{
        breaker::CooldownView,
        config::{
            EmptyAllowlistBehavior, FallbackWhenNoVideoCandidate, PolicySource, RoutingPolicy,
        },
    };

    use super::{
        DecisionKind, VideoEndpointKind, classify_video_uri, decide_for_video, is_video_uri,
    };

    fn cand(id: &str, role: AccountScheduleRole, available: bool) -> AccountScheduleCandidate {
        AccountScheduleCandidate {
            account_id: id.to_owned(),
            session_bound: role == AccountScheduleRole::FollowOnly
                || role == AccountScheduleRole::Preferred,
            role,
            available,
            weight: 100,
            in_flight: 0,
            maximum_concurrency: 4,
            last_started_at_ms: None,
            quota_reset_at_ms: None,
            quota_remaining_rank: None,
            failure_rate_basis_points: None,
            first_output_latency_ms: None,
        }
    }

    fn policy(ids: &[&str]) -> RoutingPolicy {
        RoutingPolicy {
            video_account_ids: ids.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>(),
            empty_allowlist_behavior: EmptyAllowlistBehavior::Delegate,
            fallback_when_no_video_candidate: FallbackWhenNoVideoCandidate::Filter,
            updated_at_ms: None,
            source: PolicySource::State,
            state_version: Some(1),
        }
    }

    #[test]
    fn recognizes_and_classifies_exact_video_uris() {
        assert_eq!(
            classify_video_uri("/v1/openai/backend-api/files"),
            Some(VideoEndpointKind::Files)
        );
        assert!(is_video_uri("/v1/openai/backend-api/ps/mcp?session=1"));
        assert_eq!(
            classify_video_uri("/v1/openai/backend-api/files/file_abc-123/uploaded"),
            Some(VideoEndpointKind::Uploaded)
        );
        assert!(!is_video_uri("/v1/responses"));
    }

    #[test]
    fn filters_three_non_video_accounts_even_when_video_account_is_busy() {
        let candidates = vec![
            cand("acct_1", AccountScheduleRole::Ordinary, true),
            cand("acct_2", AccountScheduleRole::Preferred, true),
            cand("acct_3", AccountScheduleRole::Ordinary, true),
            cand("acct_video", AccountScheduleRole::Ordinary, false),
        ];
        let (decision, kind) =
            decide_for_video(&candidates, &policy(&["acct_video"]), &BTreeMap::new());
        assert_eq!(kind, DecisionKind::VideoRouted);
        assert_eq!(
            decision,
            AccountScheduleDecision::DelegateFiltered {
                exclude_account_ids: vec![
                    "acct_1".to_owned(),
                    "acct_2".to_owned(),
                    "acct_3".to_owned(),
                ],
            }
        );
    }

    #[test]
    fn fails_over_to_second_video_account_when_first_is_cooled_down_and_fails_open_when_single() {
        let mut cooldowns = BTreeMap::new();
        cooldowns.insert(
            "acct_v1".to_owned(),
            CooldownView {
                account_id: "acct_v1".to_owned(),
                until_ms: 99_999,
                reason: "HTTP 403".to_owned(),
                consecutive_failures: 1,
            },
        );

        // Two video accounts: excludes acct_chat AND cooled acct_v1 -> routes cleanly to acct_v2
        let two_vid = vec![
            cand("acct_chat", AccountScheduleRole::Ordinary, true),
            cand("acct_v1", AccountScheduleRole::Ordinary, true),
            cand("acct_v2", AccountScheduleRole::Ordinary, true),
        ];
        let (dec, kind) = decide_for_video(&two_vid, &policy(&["acct_v1", "acct_v2"]), &cooldowns);
        assert_eq!(kind, DecisionKind::VideoFailoverRouted);
        assert_eq!(
            dec,
            AccountScheduleDecision::DelegateFiltered {
                exclude_account_ids: vec!["acct_chat".to_owned(), "acct_v1".to_owned()],
            }
        );

        // Single video account in cooldown: fails open to keep acct_v1 alive instead of blackholing
        let one_vid = vec![
            cand("acct_chat", AccountScheduleRole::Ordinary, true),
            cand("acct_v1", AccountScheduleRole::Ordinary, true),
        ];
        let (dec_single, _) = decide_for_video(&one_vid, &policy(&["acct_v1"]), &cooldowns);
        assert_eq!(
            dec_single,
            AccountScheduleDecision::DelegateFiltered {
                exclude_account_ids: vec!["acct_chat".to_owned()],
            }
        );
    }

    #[test]
    fn pinned_and_follow_only_and_empty_behaviors_hold() {
        let pinned = vec![cand("acct_old", AccountScheduleRole::Pinned, true)];
        assert_eq!(
            decide_for_video(&pinned, &policy(&["acct_video"]), &BTreeMap::new()),
            (
                AccountScheduleDecision::Delegate,
                DecisionKind::VideoPinnedDelegate
            )
        );

        let follow = vec![
            cand("acct_chat", AccountScheduleRole::FollowOnly, true),
            cand("acct_video", AccountScheduleRole::Ordinary, true),
        ];
        assert_eq!(
            decide_for_video(&follow, &policy(&["acct_video"]), &BTreeMap::new()),
            (
                AccountScheduleDecision::Pick {
                    account_id: "acct_video".to_owned()
                },
                DecisionKind::VideoFollowOnlyOverridePick
            )
        );

        let mut empty = policy(&[]);
        empty.empty_allowlist_behavior = EmptyAllowlistBehavior::Reject;
        assert_eq!(
            decide_for_video(
                &[cand("acct_1", AccountScheduleRole::Ordinary, true)],
                &empty,
                &BTreeMap::new()
            ),
            (AccountScheduleDecision::Reject, DecisionKind::VideoRejected)
        );
    }
}
