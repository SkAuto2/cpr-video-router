//! 手动视频权限探测：经账号在 CPRS 绑定的代理发起受限 MCP `initialize` + `tools/list`，
//! 检测账号是否拥有 `video_understanding.get_metadata` 与 `video_understanding.video_view`
//!
//! 传输策略严格对齐 CPRS 内置 `video.rs`：
//! - 响应为 `text/event-stream` 时按块流式解析 SSE，收到目标 `id` 的 JSON-RPC 回复后立刻关闭流，不等待 EOF；
//! - `notifications/initialized` 与 `DELETE` 检查状态后直接关流，不收集正文；
//! - 上限放宽至 16 MiB，兼容包含大量连接器 schema 的 `tools/list` 响应；
//! - 显式声明 `Accept-Encoding: identity`，避免底层原始 `hyper` 流收到未解压压缩字节。

use std::{collections::BTreeSet, time::Duration};

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::host::{AccountHttpRequest, AuthRuntimeAccount, HttpRequest},
    client::{HostClient, HostHttpResponse},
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
/// 单次 MCP 响应读取预算（16 MiB，低于 CPRS `gateway-host` 的 32 MiB 硬上限，足以容纳大体积 `tools/list`）
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOOL_PAGES: usize = 8;
const SINGLE_ACCOUNT_PROBE_TIMEOUT: Duration = Duration::from_secs(35);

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

/// 对单个账号执行视频 MCP 工具探测并落库结果
pub async fn probe_and_save(host_client: &HostClient, account_id: &str) -> ProbeRecord {
    let record = match tokio::time::timeout(
        SINGLE_ACCOUNT_PROBE_TIMEOUT,
        execute_probe(host_client, account_id),
    )
    .await
    {
        Ok(record) => record,
        Err(_) => ProbeRecord::new(
            ProbeStatus::Error,
            Vec::new(),
            "探测超过 35 秒超时，请检查该账号绑定的代理延迟或连通性",
        ),
    };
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
        ("Accept-Encoding".to_owned(), b"identity".to_vec()),
        ("Content-Type".to_owned(), b"application/json".to_vec()),
        ("User-Agent".to_owned(), user_agent.into_bytes()),
        ("Originator".to_owned(), originator.into_bytes()),
        ("x-openai-product-sku".to_owned(), b"codex".to_vec()),
    ];
    if !workspace.is_empty() && is_header_safe(&workspace) {
        base_headers.push(("Chatgpt-Account-Id".to_owned(), workspace.into_bytes()));
    }

    // 1. initialize（流式解析，收到 id=0 回复即刻关流）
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

    let mut init_resp = match open_mcp_http(
        host_client,
        account_id,
        credential.credential_revision,
        "POST",
        base_headers.clone(),
        init_payload,
        "initialize",
    )
    .await
    {
        Ok(resp) => resp,
        Err(msg) => return ProbeRecord::new(ProbeStatus::Error, Vec::new(), msg),
    };

    if let Some(early) = classify_non_success_response(&init_resp) {
        let _ = init_resp.body.close().await;
        return early;
    }

    let session_id = find_header(&init_resp.headers, "mcp-session-id")
        .filter(|val| !val.is_empty() && is_header_safe(val));

    let mut session_headers = base_headers;
    if let Some(ref sid) = session_id {
        session_headers.push(("mcp-session-id".to_owned(), sid.as_bytes().to_vec()));
    }

    let init_reply = match read_mcp_rpc_reply(
        host_client,
        account_id,
        credential.credential_revision,
        &session_headers,
        init_resp,
        0,
        "initialize",
    )
    .await
    {
        Ok(reply) => reply,
        Err(msg) => {
            if session_id.is_some() {
                close_mcp_session(
                    host_client,
                    account_id,
                    credential.credential_revision,
                    session_headers,
                )
                .await;
            }
            return ProbeRecord::new(ProbeStatus::Error, Vec::new(), msg);
        }
    };

    let negotiated_version =
        parse_initialize_version(&init_reply).unwrap_or_else(|| PREFERRED_MCP_VERSION.to_owned());
    if is_header_safe(&negotiated_version) {
        session_headers.push((
            "mcp-protocol-version".to_owned(),
            negotiated_version.into_bytes(),
        ));
    }

    // 2. notifications/initialized + tools/list，结束后如拿到 session_id 则做 DELETE 清理
    let outcome = list_video_tools_in_session(
        host_client,
        account_id,
        credential.credential_revision,
        &session_headers,
    )
    .await;

    if session_id.is_some() {
        close_mcp_session(
            host_client,
            account_id,
            credential.credential_revision,
            session_headers,
        )
        .await;
    }

    outcome
}

async fn close_mcp_session(
    host_client: &HostClient,
    account_id: &str,
    revision: u64,
    headers: Vec<(String, Vec<u8>)>,
) {
    if let Ok(Ok(mut resp)) = tokio::time::timeout(
        Duration::from_secs(5),
        open_mcp_http(
            host_client,
            account_id,
            revision,
            "DELETE",
            headers,
            Vec::new(),
            "delete",
        ),
    )
    .await
    {
        let _ = resp.body.close().await;
    }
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

    // notifications/initialized 为单向通知（通常返回 202），检查状态后直接关流，不等待正文 EOF
    match open_mcp_http(
        host_client,
        account_id,
        revision,
        "POST",
        headers.to_vec(),
        initialized_body,
        "notifications/initialized",
    )
    .await
    {
        Ok(mut resp) => {
            let early = classify_non_success_response(&resp);
            let _ = resp.body.close().await;
            if let Some(early) = early {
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
        let mut resp = match open_mcp_http(
            host_client,
            account_id,
            revision,
            "POST",
            headers.to_vec(),
            payload,
            "tools/list",
        )
        .await
        {
            Ok(resp) => resp,
            Err(msg) => return ProbeRecord::new(ProbeStatus::Error, Vec::new(), msg),
        };
        if let Some(early) = classify_non_success_response(&resp) {
            let _ = resp.body.close().await;
            return early;
        }

        let reply = match read_mcp_rpc_reply(
            host_client,
            account_id,
            revision,
            headers,
            resp,
            rpc_id,
            "tools/list",
        )
        .await
        {
            Ok(reply) => reply,
            Err(msg) => return ProbeRecord::new(ProbeStatus::Error, Vec::new(), msg),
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

async fn open_mcp_http(
    host_client: &HostClient,
    account_id: &str,
    credential_revision: u64,
    method: &str,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    step: &str,
) -> Result<HostHttpResponse, String> {
    host_client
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
        .map_err(|fault| format_http_fault(step, "发送请求", &fault))
}

/// 按响应类型读取 MCP JSON-RPC 回复：
/// - `text/event-stream`：逐块增量解析 SSE 事件，命中 `expected_id` 后立刻关流返回，不等待 EOF；
/// - 其他（如 `application/json`）：在 16 MiB 预算内读完后解析。
async fn read_mcp_rpc_reply(
    host_client: &HostClient,
    account_id: &str,
    credential_revision: u64,
    session_headers: &[(String, Vec<u8>)],
    mut response: HostHttpResponse,
    expected_id: i64,
    step: &str,
) -> Result<Value, String> {
    if is_event_stream_headers(&response.headers) {
        let mut scanner = SseScanner::new(MAX_RESPONSE_BYTES);
        loop {
            match response.body.read().await {
                Ok(Some(chunk)) => {
                    let events = match scanner.push(&chunk) {
                        Ok(events) => events,
                        Err(()) => {
                            let _ = response.body.close().await;
                            return Err(format!("{step} SSE 响应超出 16 MiB 上限"));
                        }
                    };
                    for data in events {
                        if let Some(reply) = handle_sse_payload(
                            host_client,
                            account_id,
                            credential_revision,
                            session_headers,
                            &data,
                            expected_id,
                        )
                        .await
                        {
                            let _ = response.body.close().await;
                            return Ok(reply);
                        }
                    }
                }
                Ok(None) => {
                    if let Some(data) = scanner.finish()
                        && let Some(reply) = handle_sse_payload(
                            host_client,
                            account_id,
                            credential_revision,
                            session_headers,
                            &data,
                            expected_id,
                        )
                        .await
                    {
                        return Ok(reply);
                    }
                    return Err(format!("{step} SSE 流已结束但未收到目标回复"));
                }
                Err(fault) => {
                    let _ = response.body.close().await;
                    return Err(format_http_fault(step, "读取 SSE", &fault));
                }
            }
        }
    }

    let bytes = response
        .body
        .collect(MAX_RESPONSE_BYTES)
        .await
        .map_err(|fault| format_http_fault(step, "读取响应", &fault))?;
    extract_rpc_reply(&bytes, expected_id)
        .ok_or_else(|| format!("{step} 返回了无法解析的响应格式（{} 字节）", bytes.len()))
}

async fn handle_sse_payload(
    host_client: &HostClient,
    account_id: &str,
    credential_revision: u64,
    session_headers: &[(String, Vec<u8>)],
    data: &str,
    expected_id: i64,
) -> Option<Value> {
    let doc: Value = serde_json::from_str(data).ok()?;
    if matches_rpc_id(&doc, expected_id) {
        return Some(doc);
    }
    if doc.get("method").and_then(Value::as_str) == Some("elicitation/create")
        && let Some(remote_id) = doc.get("id")
        && (remote_id.is_string() || remote_id.is_i64() || remote_id.is_u64())
    {
        let cancel_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": remote_id,
            "result": { "action": "cancel" }
        }))
        .unwrap_or_default();
        if let Ok(mut resp) = open_mcp_http(
            host_client,
            account_id,
            credential_revision,
            "POST",
            session_headers.to_vec(),
            cancel_body,
            "cancel_elicitation",
        )
        .await
        {
            let _ = resp.body.close().await;
        }
    }
    None
}

fn format_http_fault(step: &str, action: &str, fault: &PluginFault) -> String {
    let reason = match fault.code {
        ErrorCode::Timeout => "超时",
        ErrorCode::Capacity => "超出大小或并发上限",
        ErrorCode::PermissionDenied => "被安全策略拦截",
        ErrorCode::Upstream => "上游/代理连接中断",
        ErrorCode::InvalidInput => "请求或帧格式无效",
        _ => "调用失败",
    };
    let detail = fault.message.trim();
    if detail.is_empty() {
        format!("{step} {action}{reason}")
    } else {
        format!("{step} {action}{reason}（{detail}）")
    }
}

fn classify_non_success_response(resp: &HostHttpResponse) -> Option<ProbeRecord> {
    let status = resp.status;
    if (200..300).contains(&status) {
        return None;
    }
    if status == 403
        && find_header(&resp.headers, "cf-mitigated")
            .is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
    {
        return Some(ProbeRecord::new(
            ProbeStatus::Error,
            Vec::new(),
            "代理出口触发 Cloudflare 403 质询，请检查该账号绑定的代理 IP",
        ));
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

fn is_event_stream_headers(headers: &[(String, Vec<u8>)]) -> bool {
    find_header(headers, "content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
}

fn is_header_safe(value: &str) -> bool {
    !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// 增量 SSE 帧解析器（O(N) 线性扫描，支持分块跨边界拆分与 `\r\n`/`\n` 换行）
struct SseScanner {
    line_buf: Vec<u8>,
    data_lines: Vec<String>,
    total_bytes: usize,
    max_bytes: usize,
}

impl SseScanner {
    fn new(max_bytes: usize) -> Self {
        Self {
            line_buf: Vec::new(),
            data_lines: Vec::new(),
            total_bytes: 0,
            max_bytes,
        }
    }

    fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, ()> {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        if self.total_bytes > self.max_bytes {
            return Err(());
        }
        let mut events = Vec::new();
        let mut start = 0usize;
        for (idx, &byte) in chunk.iter().enumerate() {
            if byte == b'\n' {
                self.line_buf.extend_from_slice(&chunk[start..idx]);
                start = idx + 1;
                if let Some(ev) = self.consume_line() {
                    events.push(ev);
                }
            }
        }
        if start < chunk.len() {
            self.line_buf.extend_from_slice(&chunk[start..]);
        }
        Ok(events)
    }

    fn finish(mut self) -> Option<String> {
        if !self.line_buf.is_empty() {
            let _ = self.consume_line();
        }
        if self.data_lines.is_empty() {
            None
        } else {
            Some(self.data_lines.join("\n"))
        }
    }

    fn consume_line(&mut self) -> Option<String> {
        if self.line_buf.last() == Some(&b'\r') {
            self.line_buf.pop();
        }
        let line = String::from_utf8_lossy(&self.line_buf).into_owned();
        self.line_buf.clear();
        if line.is_empty() {
            if self.data_lines.is_empty() {
                return None;
            }
            let joined = self.data_lines.join("\n");
            self.data_lines.clear();
            return Some(joined);
        }
        if let Some(rest) = line.strip_prefix("data:") {
            self.data_lines
                .push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
        }
        None
    }
}

/// 兼容 `application/json` 单文档与 `text/event-stream` SSE 多事件流，提取匹配 `expected_id` 的回复
#[must_use]
pub fn extract_rpc_reply(raw: &[u8], expected_id: i64) -> Option<Value> {
    if let Ok(doc) = serde_json::from_slice::<Value>(raw)
        && matches_rpc_id(&doc, expected_id)
    {
        return Some(doc);
    }

    let mut scanner = SseScanner::new(usize::MAX);
    let mut events = scanner.push(raw).ok()?;
    if let Some(tail) = scanner.finish() {
        events.push(tail);
    }
    for payload in events {
        if let Ok(doc) = serde_json::from_str::<Value>(&payload)
            && matches_rpc_id(&doc, expected_id)
        {
            return Some(doc);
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
    use super::{SseScanner, extract_rpc_reply, parse_initialize_version, parse_tools_page};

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

    #[test]
    fn sse_scanner_handles_chunk_boundaries_and_large_payloads() {
        let mut scanner = SseScanner::new(2 * 1024 * 1024);
        let padding = "x".repeat(600_000);
        let full = format!(
            "event: message\r\ndata: {{\"jsonrpc\":\"2.0\",\"id\":1,\"pad\":\"{padding}\"}}\r\n\r\n"
        );
        let bytes = full.as_bytes();
        let mut collected = Vec::new();
        for chunk in bytes.chunks(16_384) {
            collected.extend(scanner.push(chunk).expect("within 2MiB limit"));
        }
        assert_eq!(collected.len(), 1);
        assert!(collected[0].contains("\"id\":1"));
    }
}
