//! 通过真实二进制帧协议驱动 `cpr_video_router::serve`，验证握手、注册、
//! 有界并发管理接口（账号列表 / 本地额度与告警 / 视频 MCP 并发探测 / 熔断解除 / 状态 CAS 保存）、
//! `observer v2` 终态耗时回填与视频自动熔断切换、`maintenance v1` 新号自动探测入池全链路行为

use std::{collections::HashMap, sync::Arc};

use cpr_video_router::{PLUGIN_ID, manifest, serve};
use gateway_plugin_sdk::{
    CallContext, ErrorCode, Frame, Handshake, Message, PROTOCOL_VERSION, PluginFault,
    RequestContext, SendState, Stage,
    call::{
        data::{QUOTA_DETAILS, QuotaDetails, QuotaFactsQuery, QuotaWindowDetails},
        host::{
            ACCOUNT_HTTP, AUTH_GET, AUTH_GET_RUNTIME, AUTH_LIST, AccountHttpRequest,
            AuthCredential, AuthGetRequest, AuthListResult, AuthRuntimeAccount, CredentialFacts,
            HTTP_STREAM_CLOSE, HTTP_STREAM_READ, HttpResponse, LOG, LogResult, STATE_GET,
            STATE_PUT, StateGetRequest, StateGetResult, StatePutRequest, StatePutResult,
            StateRecord,
        },
        management::{ManagementRegistration, ManagementRequest, ManagementResponse},
        observation::{
            Event, RequestCompleted, RequestFailure, RequestOutcome, RequestTerminal,
            RequestTimings, RequestUsage,
        },
        policy::{
            AccountScheduleCandidate, AccountScheduleDecision, AccountScheduleRequest,
            AccountScheduleRole,
        },
    },
    client::{read_frame, write_frame},
};
use serde_json::{Map, Value, json};
use tokio::io::{DuplexStream, duplex};

struct FakeHost {
    to_plugin: DuplexStream,
    from_plugin: DuplexStream,
    next_call_id: u64,
    accounts: Vec<AuthRuntimeAccount>,
    state: HashMap<(String, String), StateRecord>,
    quota_exhausted_ids: Vec<String>,
    streams: HashMap<String, Vec<Vec<u8>>>,
    keep_open_streams: std::collections::HashSet<String>,
    next_stream_id: u64,
    delete_cleanup_count: usize,
    stream_close_count: usize,
}

impl FakeHost {
    fn new(
        to_plugin: DuplexStream,
        from_plugin: DuplexStream,
        accounts: Vec<AuthRuntimeAccount>,
    ) -> Self {
        Self {
            to_plugin,
            from_plugin,
            next_call_id: 1,
            accounts,
            state: HashMap::new(),
            quota_exhausted_ids: Vec::new(),
            streams: HashMap::new(),
            keep_open_streams: std::collections::HashSet::new(),
            next_stream_id: 1,
            delete_cleanup_count: 0,
            stream_close_count: 0,
        }
    }

    async fn handshake(&mut self, configuration: Value) {
        let m = manifest().expect("manifest");
        let hello = Frame {
            message: Message::Hello {
                handshake: Handshake {
                    protocol_version: PROTOCOL_VERSION,
                    artifact_sha256: "0".repeat(64),
                    plugin_id: PLUGIN_ID.to_owned(),
                    instance_id: "inst_test".to_owned(),
                    generation: 1,
                    incarnation: "inc_1".to_owned(),
                    configuration,
                    contributes: m.contributes,
                },
            },
            payload: Vec::new(),
        };
        write_frame(&mut self.to_plugin, &hello)
            .await
            .expect("send hello");
        let reply = read_frame(&mut self.from_plugin).await.expect("read ready");
        assert!(matches!(
            reply.message,
            Message::Ready {
                protocol_version: PROTOCOL_VERSION,
                ..
            }
        ));
    }

    async fn call(
        &mut self,
        method: &str,
        stage: Stage,
        request_uri: Option<&str>,
        params: Value,
        payload: Vec<u8>,
    ) -> (Value, Vec<u8>) {
        let id = self.next_call_id;
        self.next_call_id += 2;

        let context = CallContext {
            request: request_uri.map(|uri| {
                Arc::new(RequestContext {
                    method: "POST".to_owned(),
                    uri: uri.to_owned(),
                    http_version: "HTTP/1.1".to_owned(),
                    headers: Vec::new(),
                    peer_addr: None,
                    client_ip: None,
                })
            }),
            call_id: id,
            instance_id: "inst_test".to_owned(),
            generation: 1,
            incarnation: "inc_1".to_owned(),
            stage,
            timeout_ms: 1_000,
            resource_stream: false,
            resource_scope_id: format!("scope_{id}"),
            request_id: Some(format!("req_{id}")),
            attempt_id: None,
            account_id: None,
            credential_revision: None,
        };

        write_frame(
            &mut self.to_plugin,
            &Frame {
                message: Message::Call {
                    id,
                    method: method.to_owned(),
                    context,
                    params,
                },
                payload,
            },
        )
        .await
        .expect("send call");

        loop {
            let frame = read_frame(&mut self.from_plugin).await.expect("read frame");
            match frame.message {
                Message::Result { id: rid, result } if rid == id => {
                    return (result, frame.payload);
                }
                Message::Error { id: rid, error } if rid == id => {
                    panic!("unexpected RPC error on {method}: {error:?}");
                }
                Message::Callback {
                    id: cb_id,
                    method: cb_method,
                    params: cb_params,
                    ..
                } => {
                    let reply = self.handle_callback(cb_id, &cb_method, cb_params, &frame.payload);
                    write_frame(&mut self.to_plugin, &reply)
                        .await
                        .expect("send callback reply");
                }
                Message::Suspend { .. } | Message::CallbackConsumed { .. } => {}
                Message::Resume { id: rid, epoch } => {
                    write_frame(
                        &mut self.to_plugin,
                        &Frame::control(Message::Resumed { id: rid, epoch }),
                    )
                    .await
                    .expect("send resumed");
                }
                other => panic!("unexpected frame during {method}: {other:?}"),
            }
        }
    }

    fn handle_callback(&mut self, id: u64, method: &str, params: Value, payload: &[u8]) -> Frame {
        match method {
            AUTH_LIST => {
                let result = AuthListResult {
                    accounts: self.accounts.clone(),
                    next_cursor: None,
                };
                Frame {
                    message: Message::Result {
                        id,
                        result: json!({}),
                    },
                    payload: serde_json::to_vec(&result).expect("encode auth list"),
                }
            }
            AUTH_GET_RUNTIME => {
                let req: AuthGetRequest = serde_json::from_slice(payload).expect("auth get");
                let found = self
                    .accounts
                    .iter()
                    .find(|a| a.account_id == req.account_id)
                    .cloned()
                    .expect("account exists");
                Frame {
                    message: Message::Result {
                        id,
                        result: json!({}),
                    },
                    payload: serde_json::to_vec(&found).expect("encode runtime account"),
                }
            }
            AUTH_GET => {
                let req: AuthGetRequest = serde_json::from_slice(payload).expect("auth get");
                let found = self
                    .accounts
                    .iter()
                    .find(|a| a.account_id == req.account_id)
                    .expect("account exists");
                let mut material = Map::new();
                material.insert(
                    "access_token".to_owned(),
                    Value::String(format!("tok_{}", found.account_id)),
                );
                let cred = AuthCredential {
                    account_id: found.account_id.clone(),
                    provider_id: "openai".to_owned(),
                    credential_revision: found.credential_revision,
                    facts: CredentialFacts {
                        name: found.name.clone(),
                        authentication_kind: found.authentication_kind.clone(),
                        material,
                        email: found.email.clone(),
                        upstream_user_id: None,
                        upstream_account_id: Some(format!("ws_{}", found.account_id)),
                        plan_type: found.plan_type.clone(),
                        has_refresh_token: true,
                        access_token_expires_at_ms: None,
                        next_refresh_at_ms: None,
                    },
                };
                Frame {
                    message: Message::Result {
                        id,
                        result: json!({}),
                    },
                    payload: serde_json::to_vec(&cred).expect("encode credential"),
                }
            }
            QUOTA_DETAILS => {
                let req: QuotaFactsQuery = serde_json::from_slice(payload).expect("quota req");
                let limit_reached = self.quota_exhausted_ids.contains(&req.account_id);
                let details = QuotaDetails {
                    schema_version: 1,
                    account_id: req.account_id,
                    observed_at_ms: Some(1_797_725_000_000),
                    limit_reached,
                    windows: vec![QuotaWindowDetails {
                        key: "5h".to_owned(),
                        group: "codex".to_owned(),
                        label: "5h".to_owned(),
                        limit_id: None,
                        limit_name: None,
                        role: None,
                        window_seconds: Some(18_000),
                        used_percent: Some(if limit_reached { 100.0 } else { 25.0 }),
                        reset_at_ms: None,
                        limit_reached,
                    }],
                    credits: None,
                };
                Frame {
                    message: Message::Result {
                        id,
                        result: json!({}),
                    },
                    payload: serde_json::to_vec(&details).expect("encode quota"),
                }
            }
            "host.services.call" => Frame {
                message: Message::Result {
                    id,
                    result: json!({}),
                },
                payload: serde_json::to_vec(&json!({
                    "originator": "codex_cli_rs",
                    "userAgent": "codex_cli_rs/0.179.0"
                }))
                .unwrap(),
            },
            ACCOUNT_HTTP => {
                let req: AccountHttpRequest =
                    serde_json::from_value(params).expect("account http req");
                assert_eq!(req.request.url, "https://chatgpt.com/backend-api/ps/mcp");
                let mut keep_open = false;
                let (status, resp_headers, resp_body) = if req.request.method == "DELETE" {
                    self.delete_cleanup_count += 1;
                    (204, Vec::new(), Vec::new())
                } else {
                    let rpc: Value = serde_json::from_slice(payload).expect("mcp jsonrpc");
                    match rpc.get("method").and_then(Value::as_str) {
                        Some("initialize") => (
                            200,
                            vec![(
                                "mcp-session-id".to_owned(),
                                format!("sess_{}", req.account_id).into_bytes(),
                            )],
                            serde_json::to_vec(&json!({
                                "jsonrpc": "2.0",
                                "id": 0,
                                "result": { "protocolVersion": "2025-06-18" }
                            }))
                            .unwrap(),
                        ),
                        Some("notifications/initialized") => {
                            // 模拟 202 流不立即发 EOF，验证插件直接关流不挂起
                            keep_open = true;
                            (202, Vec::new(), Vec::new())
                        }
                        Some("tools/list") => {
                            if req.account_id.starts_with("acct_video") {
                                // 模拟真实 >600 KiB 大包且保持 SSE 敞开（不发 EOF），
                                // 验证 16 MiB 上限与 SSE 命中即刻关流提前返回
                                keep_open = true;
                                let big_schema = "s".repeat(620 * 1024);
                                let sse = format!(
                                    "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"tools\":[{{\"name\":\"video_understanding.get_metadata\",\"description\":\"{big_schema}\"}},{{\"name\":\"video_understanding.video_view\"}}]}}}}\n\n"
                                );
                                (
                                    200,
                                    vec![(
                                        "content-type".to_owned(),
                                        b"text/event-stream; charset=utf-8".to_vec(),
                                    )],
                                    sse.into_bytes(),
                                )
                            } else {
                                (
                                    200,
                                    Vec::new(),
                                    serde_json::to_vec(&json!({
                                        "jsonrpc": "2.0",
                                        "id": 1,
                                        "result": { "tools": [] }
                                    }))
                                    .unwrap(),
                                )
                            }
                        }
                        other => panic!("unexpected mcp method: {other:?}"),
                    }
                };
                let stream_id = format!("stream_{}", self.next_stream_id);
                self.next_stream_id += 1;
                let chunks: Vec<Vec<u8>> = resp_body
                    .chunks(64 * 1024)
                    .map(|slice| slice.to_vec())
                    .collect();
                self.streams.insert(stream_id.clone(), chunks);
                if keep_open {
                    self.keep_open_streams.insert(stream_id.clone());
                }
                Frame {
                    message: Message::Result {
                        id,
                        result: serde_json::to_value(HttpResponse {
                            status,
                            http_version: "HTTP/2.0".to_owned(),
                            headers: resp_headers,
                            stream: Some(stream_id),
                            trailers: Vec::new(),
                        })
                        .unwrap(),
                    },
                    payload: Vec::new(),
                }
            }
            HTTP_STREAM_READ => {
                let stream_id = params["stream"].as_str().unwrap().to_owned();
                let next_chunk = self.streams.get_mut(&stream_id).and_then(|chunks| {
                    if chunks.is_empty() {
                        None
                    } else {
                        Some(chunks.remove(0))
                    }
                });
                match next_chunk {
                    Some(bytes) => Frame {
                        message: Message::Result {
                            id,
                            result: json!({ "eof": false }),
                        },
                        payload: bytes,
                    },
                    None => {
                        if self.keep_open_streams.contains(&stream_id) {
                            return Frame {
                                message: Message::Error {
                                    id,
                                    error: PluginFault::new(
                                        ErrorCode::Timeout,
                                        "unexpected read waiting for EOF on keep-open SSE/202 stream",
                                    ),
                                },
                                payload: Vec::new(),
                            };
                        }
                        self.streams.remove(&stream_id);
                        Frame {
                            message: Message::Result {
                                id,
                                result: json!({ "eof": true }),
                            },
                            payload: Vec::new(),
                        }
                    }
                }
            }
            HTTP_STREAM_CLOSE => {
                if let Some(stream_id) = params["stream"].as_str() {
                    self.streams.remove(stream_id);
                    self.keep_open_streams.remove(stream_id);
                    self.stream_close_count += 1;
                }
                Frame {
                    message: Message::Result {
                        id,
                        result: json!({}),
                    },
                    payload: Vec::new(),
                }
            }
            STATE_GET => {
                let req: StateGetRequest = serde_json::from_value(params).expect("state get req");
                let record = self.state.get(&(req.namespace, req.key)).cloned();
                Frame {
                    message: Message::Result {
                        id,
                        result: serde_json::to_value(StateGetResult { record }).expect("encode"),
                    },
                    payload: Vec::new(),
                }
            }
            STATE_PUT => {
                let req: StatePutRequest = serde_json::from_value(params).expect("state put req");
                let key = (req.namespace, req.key);
                let current_version = self.state.get(&key).map(|r| r.version);
                if req.expected_version != current_version {
                    return Frame {
                        message: Message::Error {
                            id,
                            error: PluginFault::new(ErrorCode::Conflict, "version mismatch"),
                        },
                        payload: Vec::new(),
                    };
                }
                let new_version = current_version.unwrap_or(0) + 1;
                self.state.insert(
                    key,
                    StateRecord {
                        value: req.value,
                        version: new_version,
                        schema_version: 1,
                    },
                );
                Frame {
                    message: Message::Result {
                        id,
                        result: serde_json::to_value(StatePutResult {
                            version: new_version,
                        })
                        .expect("encode"),
                    },
                    payload: Vec::new(),
                }
            }
            LOG => Frame {
                message: Message::Result {
                    id,
                    result: serde_json::to_value(LogResult { recorded: true }).expect("encode"),
                },
                payload: Vec::new(),
            },
            other => panic!("unexpected callback method: {other}"),
        }
    }

    async fn shutdown(mut self) {
        write_frame(
            &mut self.to_plugin,
            &Frame {
                message: Message::Shutdown,
                payload: Vec::new(),
            },
        )
        .await
        .expect("send shutdown");
    }
}

fn acct(id: &str, name: &str, kind: &str) -> AuthRuntimeAccount {
    AuthRuntimeAccount {
        account_id: id.to_owned(),
        provider_id: "openai".to_owned(),
        credential_revision: 1,
        name: name.to_owned(),
        email: Some(format!("{id}@example.com")),
        upstream_user_id: None,
        upstream_account_id: Some(format!("ws_{id}")),
        plan_type: Some("plus".to_owned()),
        authentication_kind: kind.to_owned(),
        enabled: true,
        credential_state: "ready".to_owned(),
        has_refresh_token: kind == "oauth",
        access_token_expires_at_ms: None,
        next_refresh_at_ms: None,
    }
}

fn cand(id: &str, role: AccountScheduleRole, available: bool) -> AccountScheduleCandidate {
    AccountScheduleCandidate {
        account_id: id.to_owned(),
        session_bound: matches!(
            role,
            AccountScheduleRole::Preferred | AccountScheduleRole::FollowOnly
        ),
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

fn completed_event(
    request_id: &str,
    account_id: &str,
    outcome: RequestOutcome,
    upstream_status: Option<u16>,
    latency_ms: u64,
) -> Value {
    let failure = (outcome != RequestOutcome::Succeeded).then_some(RequestFailure {
        outcome,
        send_state: SendState::Sent,
        attempt_count: 1,
        client_status_code: upstream_status,
        upstream_status_code: upstream_status,
        error_code: None,
        retry_after_ms: None,
    });
    serde_json::to_value(Event::RequestCompleted(Box::new(RequestCompleted {
        event_id: format!("ev_{request_id}"),
        request_id: request_id.to_owned(),
        config_revision: 1,
        operation: "openai_backend".to_owned(),
        client_key_id: Some("key_1".to_owned()),
        account_id: Some(account_id.to_owned()),
        upstream_model: None,
        service_tier: None,
        requested_model: Some("gpt-5.4".to_owned()),
        provider: Some("openai".to_owned()),
        completed_at_ms: 1_797_725_500_000,
        terminal: RequestTerminal {
            outcome,
            send_state: SendState::Sent,
            attempt_count: 1,
            client_status_code: upstream_status.or(Some(200)),
            error_code: None,
        },
        usage: RequestUsage {
            timings: Some(RequestTimings {
                latency_ms: Some(latency_ms),
                ..RequestTimings::default()
            }),
            failure,
            ..RequestUsage::default()
        },
    })))
    .unwrap()
}

#[tokio::test]
async fn full_rpc_flow_for_probe_quota_alerts_logs_and_single_key_routing() {
    let (host_write, plugin_read) = duplex(256 * 1024);
    let (plugin_write, host_read) = duplex(256 * 1024);

    let server = tokio::spawn(async move {
        serve(plugin_read, plugin_write).await.expect("serve ok");
    });

    let accounts = vec![
        acct("acct_1", "普通号1", "oauth"),
        acct("acct_2", "普通号2", "oauth"),
        acct("acct_3", "普通号3", "oauth"),
        acct("acct_video", "视频号1", "oauth"),
        acct("acct_video_2", "视频号2", "oauth"),
        acct("acct_apikey", "中转Key号", "api_key"),
    ];
    let mut host = FakeHost::new(host_write, host_read, accounts);
    host.handshake(json!({
        "circuitBreakerMinutes": 20,
        "autoProbeNewAccounts": true,
        "autoEnableProbedAccounts": true
    }))
    .await;

    // 1. plugin.register + management.register（v0.3.0 共 5 条管理路由）
    let (_reg, _) = host
        .call(
            "plugin.register",
            Stage::Registration,
            None,
            json!({}),
            Vec::new(),
        )
        .await;
    let (_mgmt_meta, mgmt_payload) = host
        .call(
            "management.register",
            Stage::Registration,
            None,
            json!({}),
            Vec::new(),
        )
        .await;
    let mgmt_reg: ManagementRegistration =
        serde_json::from_slice(&mgmt_payload).expect("decode management registration");
    assert_eq!(mgmt_reg.routes.len(), 5);

    // 2. maintenance v1: plugin.reconcile 自动并发探测全部未探测 OAuth 账号并自动启用 2 个视频账号
    let (_, _) = host
        .call(
            "plugin.reconcile",
            Stage::Maintenance,
            None,
            json!({}),
            Vec::new(),
        )
        .await;
    assert_eq!(host.delete_cleanup_count, 5);

    let (_, auto_state_body) = host
        .call(
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                method: "GET".to_owned(),
                path: "api/state".to_owned(),
                query: String::new(),
                content_type: None,
                headers: Vec::new(),
            })
            .unwrap(),
            Vec::new(),
        )
        .await;
    let auto_state: Value = serde_json::from_slice(&auto_state_body).unwrap();
    assert_eq!(
        auto_state["policy"]["videoAccountIds"],
        json!(["acct_video", "acct_video_2"])
    );

    // 3. 手动并发重测 POST api/probe 并手动保存单号策略再扩展为双视频号策略以测试熔断切换
    let (probe_meta, probe_body) = host
        .call(
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                method: "POST".to_owned(),
                path: "api/probe".to_owned(),
                query: String::new(),
                content_type: Some("application/json".to_owned()),
                headers: Vec::new(),
            })
            .unwrap(),
            serde_json::to_vec(&json!({
                "accountIds": ["acct_1", "acct_video"]
            }))
            .unwrap(),
        )
        .await;
    let resp: ManagementResponse = serde_json::from_value(probe_meta).unwrap();
    assert_eq!(resp.status, 200);
    let probe_json: Value = serde_json::from_slice(&probe_body).unwrap();
    assert_eq!(probe_json["results"]["acct_1"]["status"], "unsupported");
    assert_eq!(probe_json["results"]["acct_video"]["status"], "supported");
    assert_eq!(host.delete_cleanup_count, 7);
    assert!(host.stream_close_count >= 10);

    // 4. 模拟全部视频号额度触顶，验证 GET api/state 返回 error 级别预警
    host.quota_exhausted_ids.push("acct_video".to_owned());
    host.quota_exhausted_ids.push("acct_video_2".to_owned());
    let (_, alert_body) = host
        .call(
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                method: "GET".to_owned(),
                path: "api/state".to_owned(),
                query: String::new(),
                content_type: None,
                headers: Vec::new(),
            })
            .unwrap(),
            Vec::new(),
        )
        .await;
    let alert_state: Value = serde_json::from_slice(&alert_body).unwrap();
    assert_eq!(alert_state["alerts"][0]["severity"], "error");
    host.quota_exhausted_ids.clear();

    // 5. 普通 /v1/responses 直通 + 视频请求选号 + observer 回填成功耗时
    let (dec_val, _) = host
        .call(
            "policy.schedule_account",
            Stage::Scheduling,
            Some("/v1/responses"),
            serde_json::to_value(AccountScheduleRequest {
                request_id: "r_chat".to_owned(),
                attempt_index: 1,
                provider: "openai".to_owned(),
                model: Some("gpt-5.4".to_owned()),
                candidates: vec![
                    cand("acct_1", AccountScheduleRole::Ordinary, true),
                    cand("acct_video", AccountScheduleRole::Ordinary, true),
                ],
            })
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert_eq!(
        serde_json::from_value::<AccountScheduleDecision>(dec_val).unwrap(),
        AccountScheduleDecision::Delegate
    );

    let (dec_val, _) = host
        .call(
            "policy.schedule_account",
            Stage::Scheduling,
            Some("/v1/openai/backend-api/files"),
            serde_json::to_value(AccountScheduleRequest {
                request_id: "r_files_ok".to_owned(),
                attempt_index: 1,
                provider: "openai".to_owned(),
                model: Some("gpt-5.4".to_owned()),
                candidates: vec![
                    cand("acct_1", AccountScheduleRole::FollowOnly, true),
                    cand("acct_video", AccountScheduleRole::Preferred, true),
                    cand("acct_video_2", AccountScheduleRole::Ordinary, true),
                ],
            })
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert_eq!(
        serde_json::from_value::<AccountScheduleDecision>(dec_val).unwrap(),
        AccountScheduleDecision::Pick {
            account_id: "acct_video".to_owned(),
        }
    );

    // observer.observe 回填 r_files_ok 终态 succeeded + 148ms
    let (_, _) = host
        .call(
            "observer.observe",
            Stage::Observation,
            Some("/v1/openai/backend-api/files"),
            completed_event(
                "r_files_ok",
                "acct_video",
                RequestOutcome::Succeeded,
                None,
                148,
            ),
            Vec::new(),
        )
        .await;

    // 6. 模拟 acct_video 在 /ps/mcp 返回 HTTP 403，触发视频熔断并自动切流至 acct_video_2
    let (_, _) = host
        .call(
            "policy.schedule_account",
            Stage::Scheduling,
            Some("/v1/openai/backend-api/ps/mcp"),
            serde_json::to_value(AccountScheduleRequest {
                request_id: "r_mcp_403".to_owned(),
                attempt_index: 1,
                provider: "openai".to_owned(),
                model: None,
                candidates: vec![
                    cand("acct_1", AccountScheduleRole::Ordinary, true),
                    cand("acct_video", AccountScheduleRole::Ordinary, true),
                    cand("acct_video_2", AccountScheduleRole::Ordinary, true),
                ],
            })
            .unwrap(),
            Vec::new(),
        )
        .await;
    let (_, _) = host
        .call(
            "observer.observe",
            Stage::Observation,
            Some("/v1/openai/backend-api/ps/mcp"),
            completed_event(
                "r_mcp_403",
                "acct_video",
                RequestOutcome::Failed,
                Some(403),
                62,
            ),
            Vec::new(),
        )
        .await;

    // 下一次视频请求自动排除普通号 acct_1 + 已熔断的 acct_video，切流至健康视频号 acct_video_2
    let (failover_val, _) = host
        .call(
            "policy.schedule_account",
            Stage::Scheduling,
            Some("/v1/openai/backend-api/ps/mcp"),
            serde_json::to_value(AccountScheduleRequest {
                request_id: "r_mcp_failover".to_owned(),
                attempt_index: 1,
                provider: "openai".to_owned(),
                model: None,
                candidates: vec![
                    cand("acct_1", AccountScheduleRole::Ordinary, true),
                    cand("acct_video", AccountScheduleRole::Ordinary, true),
                    cand("acct_video_2", AccountScheduleRole::Ordinary, true),
                ],
            })
            .unwrap(),
            Vec::new(),
        )
        .await;
    assert_eq!(
        serde_json::from_value::<AccountScheduleDecision>(failover_val).unwrap(),
        AccountScheduleDecision::DelegateFiltered {
            exclude_account_ids: vec!["acct_1".to_owned(), "acct_video".to_owned()],
        }
    );

    // 7. 检查 GET api/state 的熔断计数、终态日志回填，以及 POST api/cooldowns/clear 手动解除熔断
    let (_, state_body) = host
        .call(
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                method: "GET".to_owned(),
                path: "api/state".to_owned(),
                query: String::new(),
                content_type: None,
                headers: Vec::new(),
            })
            .unwrap(),
            Vec::new(),
        )
        .await;
    let state_json: Value = serde_json::from_slice(&state_body).unwrap();
    assert_eq!(state_json["activeCooldownCount"], 1);
    assert_eq!(state_json["stats"]["videoFailoverRouted"], 1);

    let logs = state_json["recentDecisions"].as_array().unwrap();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0]["decision"], "failover_to_healthy_video");
    assert_eq!(logs[0]["selectedAccountId"], "acct_video_2");
    assert_eq!(logs[0]["outcome"], "pending");
    assert_eq!(logs[1]["outcome"], "failed");
    assert_eq!(logs[1]["statusCode"], 403);
    assert_eq!(logs[1]["latencyMs"], 62);
    assert_eq!(logs[2]["outcome"], "succeeded");
    assert_eq!(logs[2]["latencyMs"], 148);

    // 解除熔断
    let (_, cleared_body) = host
        .call(
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                method: "POST".to_owned(),
                path: "api/cooldowns/clear".to_owned(),
                query: String::new(),
                content_type: Some("application/json".to_owned()),
                headers: Vec::new(),
            })
            .unwrap(),
            serde_json::to_vec(&json!({ "accountId": "acct_video" })).unwrap(),
        )
        .await;
    let cleared_json: Value = serde_json::from_slice(&cleared_body).unwrap();
    assert_eq!(cleared_json["activeCooldownCount"], 0);

    // 清空统计与决策记录
    let (_, reset_body) = host
        .call(
            "management.handle",
            Stage::Management,
            None,
            serde_json::to_value(ManagementRequest {
                method: "POST".to_owned(),
                path: "api/stats/reset".to_owned(),
                query: String::new(),
                content_type: Some("application/json".to_owned()),
                headers: Vec::new(),
            })
            .unwrap(),
            b"{}".to_vec(),
        )
        .await;
    let reset_json: Value = serde_json::from_slice(&reset_body).unwrap();
    assert!(reset_json["recentDecisions"].as_array().unwrap().is_empty());

    host.shutdown().await;
    server.await.expect("server task finished cleanly");
}
