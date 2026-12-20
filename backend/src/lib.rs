//! CPRS 视频账号路由插件 v1.0.0：单 Key 零分组将 OpenAI 视频直传与受限视频 MCP 请求
//! 精准调度到支持视频理解的 OAuth 账号，支持有界并发探测、`observer v2` 终态耗时与自动熔断、
//! 可选新号后台自动探测入池及 `cpr-sense-mcp` 单 Key 配置导出

pub mod breaker;
pub mod config;
pub mod host;
pub mod maintenance;
pub mod management;
pub mod observer;
pub mod probe;
pub mod scheduler;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use gateway_plugin_sdk::{
    Manifest, ManifestError, PluginFault,
    client::{
        AuthorError, ComposedPlugin, HostClient, PluginBuilder, PluginSession, SessionConfig,
        SessionError, methods,
    },
};
use tokio::sync::RwLock;

use crate::{
    breaker::VideoCircuitBreaker,
    config::{BootstrapConfig, PersistedPolicy, RoutingPolicy, STATE_KEY, STATE_NAMESPACE},
    scheduler::{DecisionLog, Metrics},
};

pub const PLUGIN_ID: &str = "skauto.cpr-video-router";
const MANIFEST: &[u8] = include_bytes!("../../plugin.json");
const POLICY_CACHE_TTL: Duration = Duration::from_secs(10);

struct CachedPolicy {
    policy: RoutingPolicy,
    refreshed_at: Instant,
}

/// 插件进程内共享状态
pub struct App {
    pub bootstrap: BootstrapConfig,
    policy_cache: RwLock<Option<CachedPolicy>>,
    pub metrics: Metrics,
    pub decision_log: DecisionLog,
    pub breaker: VideoCircuitBreaker,
    auto_probe_attempts: Mutex<BTreeMap<String, u64>>,
}

impl App {
    #[must_use]
    pub fn new(bootstrap: BootstrapConfig) -> Self {
        Self {
            bootstrap,
            policy_cache: RwLock::new(None),
            metrics: Metrics::default(),
            decision_log: DecisionLog::default(),
            breaker: VideoCircuitBreaker::default(),
            auto_probe_attempts: Mutex::new(BTreeMap::new()),
        }
    }

    pub async fn store_cached_policy(&self, policy: RoutingPolicy) {
        let mut guard = self.policy_cache.write().await;
        *guard = Some(CachedPolicy {
            policy,
            refreshed_at: Instant::now(),
        });
    }

    #[must_use]
    pub fn should_attempt_auto_probe(&self, account_id: &str, now_ms: u64, retry_ms: u64) -> bool {
        let guard = self
            .auto_probe_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.get(account_id) {
            Some(&last_ms) => now_ms.saturating_sub(last_ms) >= retry_ms,
            None => true,
        }
    }

    pub fn mark_auto_probe_attempted(&self, account_id: &str, now_ms: u64) {
        let mut guard = self
            .auto_probe_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= 1_024 {
            guard.clear();
        }
        guard.insert(account_id.to_owned(), now_ms);
    }

    /// 强制从宿主状态读取最新策略并更新缓存（供管理页使用）
    ///
    /// # Errors
    /// 宿主状态读取失败时返回错误
    pub async fn refresh_policy(
        &self,
        host_client: &HostClient,
    ) -> Result<RoutingPolicy, PluginFault> {
        let record = host::state_get(host_client, STATE_NAMESPACE, STATE_KEY).await?;
        let policy = match record {
            Some(record) => match serde_json::from_value::<PersistedPolicy>(record.value) {
                Ok(persisted) => RoutingPolicy::from_persisted(persisted, record.version),
                Err(_) => self.bootstrap.as_policy(),
            },
            None => self.bootstrap.as_policy(),
        };
        self.store_cached_policy(policy.clone()).await;
        Ok(policy)
    }

    /// 调度热路径使用的带短 TTL 缓存的策略读取；状态读取异常时自动降级到缓存或初始配置
    pub async fn active_policy(&self, host_client: &HostClient) -> RoutingPolicy {
        {
            let guard = self.policy_cache.read().await;
            if let Some(cached) = guard.as_ref()
                && cached.refreshed_at.elapsed() < POLICY_CACHE_TTL
            {
                return cached.policy.clone();
            }
        }

        match self.refresh_policy(host_client).await {
            Ok(policy) => policy,
            Err(_) => {
                self.metrics.record_state_load_error();
                let guard = self.policy_cache.read().await;
                guard
                    .as_ref()
                    .map_or_else(|| self.bootstrap.as_policy(), |c| c.policy.clone())
            }
        }
    }
}

/// 解析并校验嵌入的作者清单
///
/// # Errors
/// 作者清单无效时返回错误
pub fn manifest() -> Result<Manifest, ManifestError> {
    Manifest::from_author_slice(MANIFEST)
}

/// 组合调度器、观察器、管理页与自动维护处理器
///
/// # Errors
/// 清单与注册处理器不匹配时返回错误
pub fn build_plugin(bootstrap: BootstrapConfig) -> Result<ComposedPlugin, AuthorError> {
    let app = Arc::new(App::new(bootstrap));
    let app_for_scheduler = Arc::clone(&app);
    let app_for_observer = Arc::clone(&app);
    let app_for_management = Arc::clone(&app);
    let app_for_maintenance = Arc::clone(&app);

    PluginBuilder::from_json(MANIFEST)?
        .on(methods::SCHEDULE_ACCOUNT, move |call| {
            let app = Arc::clone(&app_for_scheduler);
            async move { scheduler::handle(&app, call).await }
        })?
        .on(methods::OBSERVE, move |call| {
            let app = Arc::clone(&app_for_observer);
            async move { observer::handle(&app, call).await }
        })?
        .management(management::registration(), move |call| {
            let app = Arc::clone(&app_for_management);
            async move { management::handle(&app, call).await }
        })?
        .on(methods::RECONCILE, move |call| {
            let app = Arc::clone(&app_for_maintenance);
            async move { maintenance::handle(&app, call).await }
        })?
        .build()
}

/// 插件进程和集成测试共用 RPC 会话入口
///
/// # Errors
/// 握手、清单校验或 RPC 传输失败时返回错误
pub async fn serve<R, W>(reader: R, writer: W) -> Result<(), Box<dyn std::error::Error>>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let session = PluginSession::accept(reader, writer, SessionConfig::default()).await?;
    let manifest = manifest()?;
    if session.handshake().plugin_id != PLUGIN_ID
        || session.handshake().contributes != manifest.contributes
    {
        return Err(SessionError::Handshake.into());
    }
    let bootstrap = BootstrapConfig::from_handshake(&session.handshake().configuration);
    session.run(build_plugin(bootstrap)?).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{PLUGIN_ID, build_plugin, manifest};
    use crate::config::BootstrapConfig;
    use gateway_plugin_sdk::Capability;

    #[test]
    fn author_manifest_and_builder_are_valid() {
        let m = manifest().expect("author manifest must validate");
        assert_eq!(m.plugin_id().expect("plugin_id"), PLUGIN_ID);
        assert_eq!(m.state.len(), 2);
        assert_eq!(
            m.contributes.get(&Capability::Scheduler).unwrap().version,
            4
        );
        assert_eq!(m.contributes.get(&Capability::Observer).unwrap().version, 2);
        assert_eq!(
            m.contributes.get(&Capability::Management).unwrap().version,
            2
        );
        assert_eq!(
            m.contributes.get(&Capability::Maintenance).unwrap().version,
            1
        );
        let _plugin =
            build_plugin(BootstrapConfig::default()).expect("plugin builder must succeed");
    }
}
