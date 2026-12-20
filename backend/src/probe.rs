//! 手动视频权限探测：经账号在 CPRS 绑定的代理发起受限 MCP `initialize` + `tools/list`，
//! 检测账号是否拥有 `video_understanding.get_metadata` 与 `video_understanding.video_view`

use std::collections::BTreeSet;

use gateway_plugin_sdk::{
    call::host::{AccountHttpRequest, AuthRuntimeAccount, HttpRequest},
    client::HostClient,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{config::now_unix_ms, host};

pub const PROBES_NAMESPACE: &str = "probes";
const UPSTREAM_MCP_URL: &str = "https://chatgpt.com/backend-api/ps/mcp";
const VIDEO_METADATA_TOOL: &str = "video_understanding.get_metadata";
const VIDEO_VIEW_TOOL: &str = "video_understanding.video_view";
const CLIENT_NAME: &str = "codex-mcp-client";
const DEFAULT_CODEX_VERSION: &str = "0.179.0";
const DEFAULT_ORIGINATOR: &str = "codex_cli_rs";
const PREFERRED_MCP_VERSION: &str = "2025-06-18";
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_TOOL_PAGES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Supported,
    Unsupported,
    Error,
}

/// 持久化在宿主 `probes/<account_id>` 中的探测结果（严格匹配 `plugin.json` state schema）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbeRecord {
    pub status: ProbeStatus,
    pub checked_at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl ProbeRecord {
    fn new(status: ProbeStatus, tools: Vec<String>, message: impl Into<String>) -> Self {
        let mut msg = message.into();
        if msg.chars().count() > 240 {
            msg = msg.chars().take(240).collect();
        }
        Self {
            status,
            checked_at_ms: now_unix_ms(),
            tools,
            message: if msg.is_empty() { None } else { Some(msg) },
        }
    }
}

/// 读取已保存的单个账号探测记录
pub async fn load_probe_record(host_client: &HostClient, account_id: &str) -> Option<ProbeRecord> {
    let record = host::state_get(host_client, PROBES_NAMESPACE, account_id)
        .await
        .ok()??;
    serde_json::from_value(record.value).ok()
}

/// 对单个账号执行视频 MCP 工具探测并落库结果（仅在管理员手动点击时调用）
pub async fn probe_and_save(host_client: &HostClient, account_id: &str) -> ProbeRecord {
    let record = execute_probe(host_client, account_id).await;
    if let Ok(value) = serde_json::to_value(&record) {
        let _ = host::state_upsert(host_client, PROBES_NAMESPACE, account_id, value).await;
    }
    record
}

fn preflight_blocker(account: &AuthRuntimeAccount, now_ms: i64) -> Option<ProbeRecord> {
    if account.provider_id != "openai" || !account.authentication_kind.eq_ignore_ascii_case("oauth")
    {
        return Some(ProbeRecord::new(
            ProbeStatus::Unsupported,
            Vec::new(),
            "仅 OpenAI OAuth 账号支持视频接口",
        ));
    }
    if !account.enabled {
        return Some(ProbeRecord::new(
            ProbeStatus::Error,
            Vec::new(),
            "账号在 CPRS 中已停用，需启用后才能经其代理探测",
        ));
    }
    match account.credential_state.as_str() {
        "expired" | "invalid" | "banned" => {
            return Some(ProbeRecord::new(
                ProbeStatus::Error,
                Vec::new(),
                format!(
                    "账号凭据状态异常（{}），请先恢复登录",
                    account.credential_state
                ),
            ));
        }
        _ => {}
    }
    if account
        .access_token_expires_at_ms
        .is_some_and(|exp| exp <= now_ms + 15_000)
    {
        return Some(ProbeRecord::new(
            ProbeStatus::Error,
            Vec::new(),
            "访问令牌即将刷新，请稍等 CPRS 自动刷新后再试",
        ));
    }
    None
}

async fn execute_probe(host_client: &HostClient, account_id: &str) -> ProbeRecord {
    let account = match host::get_runtime_account(host_client, account_id).await {
        Ok(account) => account,
        Err(_) => {
            return ProbeRecord::new(ProbeStatus::Error, Vec::new(), "读取账号运行信息失败");
        }
    };
    let now_ms = i64::try_from(now_unix_ms()).unwrap_or(0);
    if let Some(blocked) = preflight_blocker(&account, now_ms) {
        return blocked;
    }

    let credential = match host::get_credential(host_client, account_id).await {
        Ok(cred) => cred,
        Err(_) => {
            return ProbeRecord::new(ProbeStatus::Error, Vec::new(), "读取账号凭据失败");
        }
    };
    let token = credential
        .facts
        .material
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned();
    if token.is_empty() || !is_header_safe(&token) {
        return ProbeRecord::new(ProbeStatus::Error, Vec::new(), "账号缺少有效访问令牌");
    }
    let workspace = credential
        .facts
        .upstream_account_id
        .or(account.upstream_account_id)
        .unwrap_or_default();

    let (codex_version, originator) = resolve_client_identity(host_client).await;
    let user_agent = format!("{CLIENT_NAME}/{codex_version}");

    let mut base_headers = vec![
        (
            "Authorization".to_owned(),
            format!("Bearer {token}").into_bytes(),
        ),
        (
            "Accept".to_owned(),
            b"application/json, text/event-stream".to_vec(),
        ),
        ("Content-Type".to_owned(), b"application/json".to_vec()),
        ("User-Agent".to_owned(), user_agent.into_bytes()),
        ("Originator".to_owned(), originator.into_bytes()),
        ("x-openai-product-sku".to_owned(), b"codex".to_vec()),
    ];
    if !workspace.is_empty() && is_header_safe(&workspace) {
        base_headers.push(("Chatgpt-Account-Id".to_owned(), workspace.into_bytes()));
    }

    // 1. initialize
    let init_payload = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {
            "protocolVersion": PREFERRED_MCP_VERSION,
            "capabilities": {
                "elicitation": { "form": {}, "url": {} }
            },
            "clientInfo": {
                "name": CLIENT_NAME,
                "title": "Codex",
                "version": codex_version
            }
        }
    }))
    .unwrap_or_default();

    let init_resp = match send_mcp_http(
        host_client,
        account_id,
        credential.credential_revision,
        "POST",
        base_headers.clone(),
        init_payload,
    )
    .await
    {
        Ok(resp) => resp,
        Err(msg) => return ProbeRecord::new(ProbeStatus::Error, Vec::new(), msg),
    };

    if let Some(early) = classify_non_success_status(init_resp.status) {
        return early;
    }

    let session_id = find_header(&init_resp.headers, "mcp-session-id")
        .filter(|val| !val.is_empty() && is_header_safe(val));

    let negotiated_version = extract_rpc_reply(&init_resp.body, 0)
        .and_then(|reply| parse_initialize_version(&reply))
        .unwrap_or_else(|| PREFERRED_MCP_VERSION.to_owned());

    let mut session_headers = base_headers;
    if let Some(ref sid) = session_id {
        session_headers.push(("mcp-session-id".to_owned(), sid.as_bytes().to_vec()));
    }
    if is_header_safe(&negotiated_version) {
        session_headers.push((
            "mcp-protocol-version".to_owned(),
            negotiated_version.into_bytes(),
        ));
    }

    // 2. notifications/initialized + tools/list，结束后如果拿到过 session_id 则做 DELETE 清理
    let outcome = list_video_tools_in_session(
        host_client,
        account_id,
        credential.credential_revision,
        &session_headers,
    )
    .await;

    if session_id.is_some() {
        let _ = send_mcp_http(
            host_client,
            account_id,
            credential.credential_revision,
            "DELETE",
            session_headers,
            Vec::new(),
        )
        .await;
    }

    outcome
}

async fn list_video_tools_in_session(
    host_client: &HostClient,
    account_id: &str,
    revision: u64,
    headers: &[(String, Vec<u8>)],
) -> ProbeRecord {
    let initialized_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }))
    .unwrap_or_default();

    match send_mcp_http(
        host_client,
        account_id,
        revision,
        "POST",
        headers.to_vec(),
        initialized_body,
    )
    .await
    {
        Ok(resp) => {
            if let Some(early) = classify_non_success_status(resp.status) {
                return early;
            }
        }
        Err(msg) => return ProbeRecord::new(ProbeStatus::Error, Vec::new(), msg),
    }

    let mut found_video_tools = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors = BTreeSet::new();

    for page_idx in 0..MAX_TOOL_PAGES {
        let rpc_id = i64::try_from(page_idx + 1).unwrap_or(1);
        let req_json = match cursor.as_deref() {
            Some(c) => json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/list",
                "params": { "cursor": c }
            }),
            None => json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/list"
            }),
        };
        let payload = serde_json::to_vec(&req_json).unwrap_or_default();
        let resp = match send_mcp_http(
            host_client,
            account_id,
            revision,
            "POST",
            headers.to_vec(),
            payload,
        )
        .await
        {
            Ok(resp) => resp,
            Err(msg) => return ProbeRecord::new(ProbeStatus::Error, Vec::new(), msg),
        };
        if let Some(early) = classify_non_success_status(resp.status) {
            return early;
        }

        let Some(reply) = extract_rpc_reply(&resp.body, rpc_id) else {
            return ProbeRecord::new(
                ProbeStatus::Error,
                Vec::new(),
                "上游 tools/list 返回了无法解析的响应格式",
            );
        };
        if reply.get("error").is_some() {
            return ProbeRecord::new(
                ProbeStatus::Unsupported,
                Vec::new(),
                "上游拒绝列出视频 MCP 工具",
            );
        }
        let Some((page_tools, next_cursor)) = parse_tools_page(&reply) else {
            return ProbeRecord::new(
                ProbeStatus::Error,
                Vec::new(),
                "上游 tools/list 结果结构异常",
            );
        };
        for tool_name in page_tools {
            if tool_name == VIDEO_METADATA_TOOL || tool_name == VIDEO_VIEW_TOOL {
                found_video_tools.insert(tool_name);
            }
        }
        if found_video_tools.contains(VIDEO_METADATA_TOOL)
            && found_video_tools.contains(VIDEO_VIEW_TOOL)
        {
            break;
        }
        match next_cursor {
            Some(next) if !next.is_empty() && seen_cursors.insert(next.clone()) => {
                cursor = Some(next);
            }
            _ => break,
        }
    }

    let tools: Vec<String> = found_video_tools.into_iter().collect();
    if tools.iter().any(|t| t == VIDEO_METADATA_TOOL) && tools.iter().any(|t| t == VIDEO_VIEW_TOOL)
    {
        ProbeRecord::new(
            ProbeStatus::Supported,
            tools,
            "已检测到 get_metadata 与 video_view 工具",
        )
    } else if tools.is_empty() {
        ProbeRecord::new(
            ProbeStatus::Unsupported,
            tools,
            "上游 MCP 工具列表中不含视频理解工具",
        )
    } else {
        ProbeRecord::new(
            ProbeStatus::Unsupported,
            tools,
            "上游仅返回部分视频工具，缺少完整权限",
        )
    }
}

struct CollectedHttp {
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

async fn send_mcp_http(
    host_client: &HostClient,
    account_id: &str,
    credential_revision: u64,
    method: &str,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
) -> Result<CollectedHttp, String> {
    let response = host_client
        .account_http(
            AccountHttpRequest {
                account_id: account_id.to_owned(),
                credential_revision,
                request: HttpRequest {
                    method: method.to_owned(),
                    url: UPSTREAM_MCP_URL.to_owned(),
                    headers,
                },
            },
            body,
        )
        .await
        .map_err(|fault| format!("代理或网络请求失败（{:?}）", fault.code))?;

    let status = response.status;
    let resp_headers = response.headers;
    let bytes = response
        .body
        .collect(MAX_RESPONSE_BYTES)
        .await
        .map_err(|_| "读取上游响应超时或超出大小上限".to_owned())?;

    Ok(CollectedHttp {
        status,
        headers: resp_headers,
        body: bytes,
    })
}

fn classify_non_success_status(status: u16) -> Option<ProbeRecord> {
    if (200..300).contains(&status) {
        return None;
    }
    Some(match status {
        401 => ProbeRecord::new(
            ProbeStatus::Error,
            Vec::new(),
            "上游返回 401 未授权，请等待令牌刷新或重新登录",
        ),
        403 | 404 => ProbeRecord::new(
            ProbeStatus::Unsupported,
            Vec::new(),
            format!("上游拒绝视频 MCP 端点（HTTP {status}），该账号无视频权限"),
        ),
        429 => ProbeRecord::new(
            ProbeStatus::Error,
            Vec::new(),
            "上游触发 429 频率限制，请稍后再试",
        ),
        _ => ProbeRecord::new(
            ProbeStatus::Error,
            Vec::new(),
            format!("上游返回异常状态（HTTP {status}）"),
        ),
    })
}

async fn resolve_client_identity(host_client: &HostClient) -> (String, String) {
    let Some(profile) = host::openai_client_profile(host_client).await else {
        return (
            DEFAULT_CODEX_VERSION.to_owned(),
            DEFAULT_ORIGINATOR.to_owned(),
        );
    };
    let originator = profile
        .get("originator")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_header_safe(s))
        .unwrap_or(DEFAULT_ORIGINATOR)
        .to_owned();

    let version = profile
        .get("codexVersion")
        .and_then(Value::as_str)
        .or_else(|| {
            profile
                .get("userAgent")
                .and_then(Value::as_str)
                .and_then(|ua| ua.split_once('/').map(|(_, rest)| rest))
                .map(|rest| rest.split_whitespace().next().unwrap_or(rest))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_header_safe(s))
        .unwrap_or(DEFAULT_CODEX_VERSION)
        .to_owned();

    (version, originator)
}

fn find_header(headers: &[(String, Vec<u8>)], target: &str) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(target))
        .and_then(|(_, val)| std::str::from_utf8(val).ok())
        .map(|s| s.trim().to_owned())
}

fn is_header_safe(value: &str) -> bool {
    !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// 兼容 `application/json` 单文档与 `text/event-stream` SSE 多事件流，提取匹配 `expected_id` 的回复
#[must_use]
pub fn extract_rpc_reply(raw: &[u8], expected_id: i64) -> Option<Value> {
    if let Ok(doc) = serde_json::from_slice::<Value>(raw)
        && matches_rpc_id(&doc, expected_id)
    {
        return Some(doc);
    }

    let text = std::str::from_utf8(raw).ok()?;
    let mut data_lines: Vec<&str> = Vec::new();
    for line in text.lines().chain(std::iter::once("")) {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            if !data_lines.is_empty() {
                let joined = data_lines.join("\n");
                data_lines.clear();
                if let Ok(doc) = serde_json::from_str::<Value>(&joined)
                    && matches_rpc_id(&doc, expected_id)
                {
                    return Some(doc);
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    None
}

fn matches_rpc_id(doc: &Value, expected_id: i64) -> bool {
    doc.get("method").is_none() && doc.get("id").and_then(Value::as_i64) == Some(expected_id)
}

#[must_use]
pub fn parse_initialize_version(reply: &Value) -> Option<String> {
    reply
        .get("result")?
        .get("protocolVersion")?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

#[must_use]
pub fn parse_tools_page(reply: &Value) -> Option<(Vec<String>, Option<String>)> {
    let result = reply.get("result")?;
    let tools = result.get("tools")?.as_array()?;
    let names = tools
        .iter()
        .filter_map(|item| item.get("name").and_then(Value::as_str))
        .map(ToOwned::to_owned)
        .collect();
    let next_cursor = result
        .get("nextCursor")
        .or_else(|| result.get("next_cursor"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Some((names, next_cursor))
}

#[cfg(test)]
mod tests {
    use super::{extract_rpc_reply, parse_initialize_version, parse_tools_page};

    #[test]
    fn parses_json_and_sse_mcp_replies() {
        let json_body = br#"{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-06-18"}}"#;
        let reply = extract_rpc_reply(json_body, 0).expect("json reply");
        assert_eq!(
            parse_initialize_version(&reply).as_deref(),
            Some("2025-06-18")
        );

        let sse_body = concat!(
            "event: message\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"notifications/message\"}\r\n\r\n",
            "event: message\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[",
            "{\"name\":\"video_understanding.get_metadata\"},",
            "{\"name\":\"video_understanding.video_view\"}",
            "],\"nextCursor\":null}}\r\n\r\n"
        );
        let reply = extract_rpc_reply(sse_body.as_bytes(), 1).expect("sse reply");
        let (tools, cursor) = parse_tools_page(&reply).expect("tools page");
        assert_eq!(
            tools,
            vec![
                "video_understanding.get_metadata".to_owned(),
                "video_understanding.video_view".to_owned()
            ]
        );
        assert!(cursor.is_none());
    }
}
