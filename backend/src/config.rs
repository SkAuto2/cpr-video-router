//! 插件配置、持久化路由策略与校验规则

use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const STATE_NAMESPACE: &str = "routing";
pub const STATE_KEY: &str = "policy";
pub const MAX_VIDEO_ACCOUNTS: usize = 256;
pub const DEFAULT_CIRCUIT_BREAKER_MINUTES: u32 = 20;
const MAX_ACCOUNT_ID_LEN: usize = 128;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyAllowlistBehavior {
    #[default]
    Delegate,
    Reject,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackWhenNoVideoCandidate {
    #[default]
    Filter,
    Delegate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    State,
    ConfigDefault,
}

/// 来自插件握手 `configuration` 的引导配置与自动化选项
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapConfig {
    pub default_video_account_ids: BTreeSet<String>,
    pub empty_allowlist_behavior: EmptyAllowlistBehavior,
    pub fallback_when_no_video_candidate: FallbackWhenNoVideoCandidate,
    pub circuit_breaker_minutes: u32,
    pub auto_probe_new_accounts: bool,
    pub auto_enable_probed_accounts: bool,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            default_video_account_ids: BTreeSet::new(),
            empty_allowlist_behavior: EmptyAllowlistBehavior::Delegate,
            fallback_when_no_video_candidate: FallbackWhenNoVideoCandidate::Filter,
            circuit_breaker_minutes: DEFAULT_CIRCUIT_BREAKER_MINUTES,
            auto_probe_new_accounts: false,
            auto_enable_probed_accounts: false,
        }
    }
}

const fn default_circuit_breaker_minutes() -> u32 {
    DEFAULT_CIRCUIT_BREAKER_MINUTES
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBootstrapConfig {
    #[serde(default)]
    default_video_account_ids: Vec<String>,
    #[serde(default)]
    empty_allowlist_behavior: EmptyAllowlistBehavior,
    #[serde(default)]
    fallback_when_no_video_candidate: FallbackWhenNoVideoCandidate,
    #[serde(default = "default_circuit_breaker_minutes")]
    circuit_breaker_minutes: u32,
    #[serde(default)]
    auto_probe_new_accounts: bool,
    #[serde(default)]
    auto_enable_probed_accounts: bool,
}

impl Default for RawBootstrapConfig {
    fn default() -> Self {
        Self {
            default_video_account_ids: Vec::new(),
            empty_allowlist_behavior: EmptyAllowlistBehavior::Delegate,
            fallback_when_no_video_candidate: FallbackWhenNoVideoCandidate::Filter,
            circuit_breaker_minutes: DEFAULT_CIRCUIT_BREAKER_MINUTES,
            auto_probe_new_accounts: false,
            auto_enable_probed_accounts: false,
        }
    }
}

impl BootstrapConfig {
    #[must_use]
    pub fn from_handshake(value: &Value) -> Self {
        let raw = serde_json::from_value::<RawBootstrapConfig>(value.clone()).unwrap_or_default();
        let default_video_account_ids = sanitize_account_ids(raw.default_video_account_ids)
            .unwrap_or_default()
            .into_iter()
            .collect();
        Self {
            default_video_account_ids,
            empty_allowlist_behavior: raw.empty_allowlist_behavior,
            fallback_when_no_video_candidate: raw.fallback_when_no_video_candidate,
            circuit_breaker_minutes: raw.circuit_breaker_minutes.min(1_440),
            auto_probe_new_accounts: raw.auto_probe_new_accounts,
            auto_enable_probed_accounts: raw.auto_enable_probed_accounts,
        }
    }

    #[must_use]
    pub fn as_policy(&self) -> RoutingPolicy {
        RoutingPolicy {
            video_account_ids: self.default_video_account_ids.clone(),
            empty_allowlist_behavior: self.empty_allowlist_behavior,
            fallback_when_no_video_candidate: self.fallback_when_no_video_candidate,
            updated_at_ms: None,
            source: PolicySource::ConfigDefault,
            state_version: None,
        }
    }
}

/// 持久化在宿主 `routing/policy` 中的状态记录，与 `plugin.json` state schema 严格一致
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersistedPolicy {
    pub video_account_ids: Vec<String>,
    pub empty_allowlist_behavior: EmptyAllowlistBehavior,
    pub fallback_when_no_video_candidate: FallbackWhenNoVideoCandidate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<u64>,
}

/// 调度器与管理页共用的生效策略快照
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingPolicy {
    pub video_account_ids: BTreeSet<String>,
    pub empty_allowlist_behavior: EmptyAllowlistBehavior,
    pub fallback_when_no_video_candidate: FallbackWhenNoVideoCandidate,
    pub updated_at_ms: Option<u64>,
    pub source: PolicySource,
    pub state_version: Option<u64>,
}

impl RoutingPolicy {
    #[must_use]
    pub fn from_persisted(persisted: PersistedPolicy, version: u64) -> Self {
        let video_account_ids = sanitize_account_ids(persisted.video_account_ids)
            .unwrap_or_default()
            .into_iter()
            .collect();
        Self {
            video_account_ids,
            empty_allowlist_behavior: persisted.empty_allowlist_behavior,
            fallback_when_no_video_candidate: persisted.fallback_when_no_video_candidate,
            updated_at_ms: persisted.updated_at_ms,
            source: PolicySource::State,
            state_version: Some(version),
        }
    }

    #[must_use]
    pub fn sorted_ids(&self) -> Vec<String> {
        self.video_account_ids.iter().cloned().collect()
    }
}

/// 清洗并校验账号 ID 列表（去空白、去重、排序、限制长度和数量）
///
/// # Errors
/// 任一账号 ID 为空、过长、包含控制字符或总数超限时返回中文提示
pub fn sanitize_account_ids(raw: Vec<String>) -> Result<Vec<String>, &'static str> {
    let mut unique = BTreeSet::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_ACCOUNT_ID_LEN
            || trimmed.chars().any(char::is_control)
        {
            return Err("账号 ID 格式无效");
        }
        unique.insert(trimmed.to_owned());
        if unique.len() > MAX_VIDEO_ACCOUNTS {
            return Err("支持视频的账号数量超过上限");
        }
    }
    Ok(unique.into_iter().collect())
}

#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
