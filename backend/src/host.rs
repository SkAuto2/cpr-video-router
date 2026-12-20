//! 宿主回调封装：OpenAI 账号与凭据、额度快照、客户端身份、私有状态读写与脱敏日志

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::{
        data::{QuotaDetails, QuotaFactsQuery},
        host::{
            AUTH_GET, AUTH_GET_RUNTIME, AUTH_LIST, AuthCredential, AuthGetRequest, AuthListRequest,
            AuthListResult, AuthRuntimeAccount, LOG, LogLevel, LogRequest, STATE_GET, STATE_PUT,
            StateGetRequest, StateGetResult, StatePutRequest, StatePutResult, StateRecord,
        },
        services::settings::PreviewClientProfile,
    },
    client::{HostClient, SessionError},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

const MAX_ACCOUNT_PAGES: usize = 50;
const ACCOUNT_PAGE_LIMIT: u16 = 200;

fn invalid_reply() -> PluginFault {
    PluginFault::new(ErrorCode::Fault, "host callback returned invalid payload")
}

async fn payload_call<I: Serialize, O: DeserializeOwned>(
    host: &HostClient,
    method: &str,
    input: &I,
) -> Result<O, PluginFault> {
    let body = serde_json::to_vec(input).map_err(|_| invalid_reply())?;
    let reply = host
        .call(method, json!({}), body)
        .await
        .map_err(SessionError::into_plugin_fault)?;
    serde_json::from_slice(&reply.payload).map_err(|_| invalid_reply())
}

async fn metadata_call<I: Serialize, O: DeserializeOwned>(
    host: &HostClient,
    method: &str,
    input: &I,
) -> Result<O, PluginFault> {
    let params = serde_json::to_value(input).map_err(|_| invalid_reply())?;
    let reply = host
        .call(method, params, Vec::new())
        .await
        .map_err(SessionError::into_plugin_fault)?;
    serde_json::from_value(reply.result).map_err(|_| invalid_reply())
}

/// 分页列出 CPRS 中全部 OpenAI 账号的运行投影（不含原始凭据）
///
/// # Errors
/// 宿主回调失败或账号分页异常时返回错误
pub async fn list_openai_accounts(
    host: &HostClient,
) -> Result<Vec<AuthRuntimeAccount>, PluginFault> {
    let mut accounts = Vec::new();
    let mut cursor = None;
    for _ in 0..MAX_ACCOUNT_PAGES {
        let page: AuthListResult = payload_call(
            host,
            AUTH_LIST,
            &AuthListRequest {
                provider_id: Some("openai".to_owned()),
                cursor,
                limit: ACCOUNT_PAGE_LIMIT,
            },
        )
        .await?;
        accounts.extend(page.accounts);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(accounts),
        }
    }
    Err(PluginFault::new(
        ErrorCode::Capacity,
        "too many OpenAI accounts to list",
    ))
}

/// 读取单个账号的运行投影（不含原始凭据）
///
/// # Errors
/// 账号不存在或回调失败时返回错误
pub async fn get_runtime_account(
    host: &HostClient,
    account_id: &str,
) -> Result<AuthRuntimeAccount, PluginFault> {
    payload_call(
        host,
        AUTH_GET_RUNTIME,
        &AuthGetRequest {
            account_id: account_id.to_owned(),
        },
    )
    .await
}

/// 读取单个账号的凭据材料（仅在探测调用栈内存中使用，禁止落盘或入日志）
///
/// # Errors
/// 账号不存在或回调失败时返回错误
pub async fn get_credential(
    host: &HostClient,
    account_id: &str,
) -> Result<AuthCredential, PluginFault> {
    payload_call(
        host,
        AUTH_GET,
        &AuthGetRequest {
            account_id: account_id.to_owned(),
        },
    )
    .await
}

/// 读取宿主本地已缓存的账号额度详情（零上游请求）
pub async fn quota_details_optional(host: &HostClient, account_id: &str) -> Option<QuotaDetails> {
    host.quota_details(QuotaFactsQuery {
        account_id: account_id.to_owned(),
    })
    .await
    .ok()
}

/// 读取宿主当前的 OpenAI Codex 客户端身份（UA / Originator / 版本）
pub async fn openai_client_profile(host: &HostClient) -> Option<Map<String, Value>> {
    host.service::<PreviewClientProfile>(("openai".to_owned(), None))
        .await
        .ok()
}

/// 读取插件私有状态记录
///
/// # Errors
/// 宿主状态读取失败时返回错误
pub async fn state_get(
    host: &HostClient,
    namespace: &str,
    key: &str,
) -> Result<Option<StateRecord>, PluginFault> {
    let result: StateGetResult = metadata_call(
        host,
        STATE_GET,
        &StateGetRequest {
            namespace: namespace.to_owned(),
            key: key.to_owned(),
        },
    )
    .await?;
    Ok(result.record)
}

/// CAS 写入插件私有状态记录
///
/// # Errors
/// 版本冲突（`Conflict`）、schema 拒绝或宿主写入失败时返回错误
pub async fn state_put(
    host: &HostClient,
    namespace: &str,
    key: &str,
    value: Value,
    expected_version: Option<u64>,
) -> Result<u64, PluginFault> {
    let result: StatePutResult = metadata_call(
        host,
        STATE_PUT,
        &StatePutRequest {
            namespace: namespace.to_owned(),
            key: key.to_owned(),
            value,
            expected_version,
        },
    )
    .await?;
    Ok(result.version)
}

/// 幂等覆盖单键状态（遇并发冲突自动重读版本重试最多 3 次，供探测结果落库使用）
///
/// # Errors
/// 多次冲突或宿主状态写入失败时返回错误
pub async fn state_upsert(
    host: &HostClient,
    namespace: &str,
    key: &str,
    value: Value,
) -> Result<u64, PluginFault> {
    for _ in 0..3 {
        let current = state_get(host, namespace, key).await?;
        let expected = current.map(|r| r.version);
        match state_put(host, namespace, key, value.clone(), expected).await {
            Ok(ver) => return Ok(ver),
            Err(fault) if fault.code == ErrorCode::Conflict => continue,
            Err(fault) => return Err(fault),
        }
    }
    Err(PluginFault::new(
        ErrorCode::Conflict,
        "state upsert conflicted repeatedly",
    ))
}

/// 记录固定事件名的脱敏诊断日志；日志失败不影响业务
pub async fn log(host: &HostClient, event: &str, level: LogLevel, fields: Value) {
    let fields = match fields {
        Value::Object(map) => map.into_iter().collect(),
        _ => std::collections::BTreeMap::new(),
    };
    let request = LogRequest {
        event: event.to_owned(),
        level,
        fields,
    };
    let _: Result<Value, _> = metadata_call(host, LOG, &request).await;
}
