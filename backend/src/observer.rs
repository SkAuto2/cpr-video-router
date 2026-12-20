//! `observer v2` 处理器：关联视频请求的最终成败、上游状态码与耗时，并驱动视频熔断器

use gateway_plugin_sdk::{
    PluginFault,
    call::{
        host::LogLevel,
        observation::{Event, RequestOutcome},
    },
    client::{Empty, TypedCall, TypedReply},
};
use serde_json::json;

use crate::{
    App,
    config::now_unix_ms,
    host,
    scheduler::{DecisionCompletion, classify_video_uri},
};

const fn outcome_label(outcome: RequestOutcome) -> &'static str {
    match outcome {
        RequestOutcome::Succeeded => "succeeded",
        RequestOutcome::Failed => "failed",
        RequestOutcome::Rejected => "rejected",
        RequestOutcome::Cancelled => "cancelled",
        RequestOutcome::Incomplete => "incomplete",
    }
}

/// `observer.observe` RPC 入口
///
/// # Errors
/// 观察回调绝不阻塞或抛错影响宿主，始终返回 `Ok(Empty)`
pub async fn handle(app: &App, call: TypedCall<Event>) -> Result<TypedReply<Empty>, PluginFault> {
    let Event::RequestCompleted(completed) = call.request else {
        return Ok(TypedReply::new(Empty {}));
    };

    let endpoint_kind = call
        .context
        .request
        .as_deref()
        .and_then(|req| classify_video_uri(&req.uri));
    let tracked = app.decision_log.has_request(&completed.request_id);

    if endpoint_kind.is_none() && !tracked {
        return Ok(TypedReply::new(Empty {}));
    }

    let latency_ms = completed
        .usage
        .timings
        .as_ref()
        .and_then(|t| t.latency_ms.or(t.upstream_response_ms));
    let upstream_status = completed
        .usage
        .failure
        .as_ref()
        .and_then(|f| f.upstream_status_code);
    let client_status = completed.terminal.client_status_code;
    let error_code = completed.terminal.error_code.clone().or_else(|| {
        completed
            .usage
            .failure
            .as_ref()
            .and_then(|f| f.error_code.clone())
    });

    app.decision_log.complete(DecisionCompletion {
        request_id: completed.request_id.clone(),
        endpoint_fallback: endpoint_kind.map_or("video", |k| k.as_str()),
        requested_model: completed.requested_model.clone(),
        completed_at_ms: completed.completed_at_ms,
        outcome: outcome_label(completed.terminal.outcome),
        latency_ms,
        status_code: upstream_status.or(client_status),
        error_code: error_code.clone(),
        account_id: completed.account_id.clone(),
    });

    if let Some(account_id) = completed.account_id.as_deref() {
        match completed.terminal.outcome {
            RequestOutcome::Succeeded => {
                app.breaker.record_success(account_id);
            }
            RequestOutcome::Failed => {
                if let Some(tripped) = app.breaker.record_failure(
                    account_id,
                    upstream_status,
                    client_status,
                    error_code.as_deref(),
                    app.bootstrap.circuit_breaker_minutes,
                    now_unix_ms(),
                ) {
                    host::log(
                        &call.host,
                        "video_router.account_cooled_down",
                        LogLevel::Warn,
                        json!({
                            "account_id": tripped.account_id,
                            "until_ms": tripped.until_ms,
                            "consecutive_failures": tripped.consecutive_failures,
                        }),
                    )
                    .await;
                }
            }
            RequestOutcome::Rejected | RequestOutcome::Cancelled | RequestOutcome::Incomplete => {}
        }
    }

    Ok(TypedReply::new(Empty {}))
}
