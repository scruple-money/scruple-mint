//! JSON-RPC over WebSockets for quote reads and state subscriptions.
//!
//! A client connects to `/v1/ws`, calls `mint_quote.subscribe` or `melt_quote.subscribe` with a
//! quote ID, and receives an initial `*.updated` notification followed by notifications whenever
//! the public quote record changes. Existing HTTP routes remain available for polling and writes.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use tokio::sync::OwnedSemaphorePermit;

use scruple_mint_fed::{FedError, ScrupleL1Rpc, StarkVerifier};

use crate::error::{codes, spawn_blocking_api, spawn_blocking_join, ApiError};
use crate::rate_limit::RateLimitClass;
use crate::router::{enforce_rate_limit, ApiState, MaybePeerAddr};

const MAX_SUBSCRIPTIONS_PER_SOCKET: usize = 32;
const MAX_RPC_BATCH_SIZE: usize = 64;
const QUOTE_POLL_INTERVAL: Duration = Duration::from_secs(1);
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
enum QuoteKind {
    Mint,
    Melt,
}

impl QuoteKind {
    fn update_method(self) -> &'static str {
        match self {
            Self::Mint => "mint_quote.updated",
            Self::Melt => "melt_quote.updated",
        }
    }
}

struct QuoteSubscription {
    kind: QuoteKind,
    quote_id: String,
    last_value: Value,
    _permit: OwnedSemaphorePermit,
}

struct DispatchResult {
    response: Option<Value>,
    initial_notification: Option<(u64, QuoteKind, Value)>,
}

#[derive(Clone)]
struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }
}

pub(crate) async fn ws_endpoint<R, V>(
    State(state): State<ApiState<R, V>>,
    connect_info: MaybePeerAddr,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let client_ip = match enforce_rate_limit(&state, connect_info, &headers, RateLimitClass::Read) {
        Ok(ip) => ip,
        Err(error) => return error.into_response(),
    };
    let Ok(connection_permit) =
        std::sync::Arc::clone(&state.websocket_connections).try_acquire_owned()
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    ws.max_message_size(state.config.max_body_bytes)
        .on_upgrade(move |socket| async move {
            let _connection_permit = connection_permit;
            handle_socket(socket, state, client_ip).await;
        })
}

async fn handle_socket<R, V>(mut socket: WebSocket, state: ApiState<R, V>, client_ip: IpAddr)
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let mut subscriptions = BTreeMap::<u64, QuoteSubscription>::new();
    let mut next_subscription_id = 1_u64;
    let mut last_quote_poll = tokio::time::Instant::now();
    let mut last_ping = tokio::time::Instant::now();
    let mut awaiting_pong = false;

    loop {
        let until_poll = QUOTE_POLL_INTERVAL.saturating_sub(last_quote_poll.elapsed());
        let until_ping = WS_PING_INTERVAL.saturating_sub(last_ping.elapsed());
        let wait_for = std::cmp::min(until_poll, until_ping);
        let incoming = tokio::time::timeout(wait_for, socket.recv()).await;

        if last_quote_poll.elapsed() >= QUOTE_POLL_INTERVAL {
            if !subscriptions.is_empty()
                && !refresh_subscriptions(&mut socket, &state, &mut subscriptions).await
            {
                break;
            }
            last_quote_poll = tokio::time::Instant::now();
        }
        if last_ping.elapsed() >= WS_PING_INTERVAL {
            if awaiting_pong {
                let _ = socket.send(Message::Close(None)).await;
                break;
            }
            if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                break;
            }
            last_ping = tokio::time::Instant::now();
            awaiting_pong = true;
        }

        match incoming {
            Ok(incoming) => match incoming {
                Some(Ok(Message::Text(text))) => {
                    if state
                        .rate_limiter
                        .check_and_consume(client_ip, RateLimitClass::Read)
                        .is_err()
                    {
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                    let request: Value = match serde_json::from_str(text.as_str()) {
                        Ok(request) => request,
                        Err(_) => {
                            if send_json(
                                &mut socket,
                                json_rpc_error(Value::Null, -32700, "Parse error"),
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    };

                    let (response, initial_notifications) = dispatch_message(
                        request,
                        &state,
                        &mut subscriptions,
                        &mut next_subscription_id,
                    )
                    .await;
                    if let Some(response) = response {
                        if send_json(&mut socket, response).await.is_err() {
                            break;
                        }
                    }
                    let mut send_failed = false;
                    for (subscription_id, kind, quote) in initial_notifications {
                        if send_json(
                            &mut socket,
                            quote_notification(subscription_id, kind, quote),
                        )
                        .await
                        .is_err()
                        {
                            send_failed = true;
                            break;
                        }
                    }
                    if send_failed {
                        break;
                    }
                }
                Some(Ok(Message::Ping(data))) => {
                    if socket.send(Message::Pong(data)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(Message::Binary(_))) => {
                    if state
                        .rate_limiter
                        .check_and_consume(client_ip, RateLimitClass::Read)
                        .is_err()
                    {
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                    if send_json(
                        &mut socket,
                        json_rpc_error(
                            Value::Null,
                            -32600,
                            "WebSocket requests must be JSON text messages",
                        ),
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                Some(Ok(Message::Pong(_))) => awaiting_pong = false,
            },
            Err(_) => {}
        }
    }
}

async fn dispatch_message<R, V>(
    request: Value,
    state: &ApiState<R, V>,
    subscriptions: &mut BTreeMap<u64, QuoteSubscription>,
    next_subscription_id: &mut u64,
) -> (Option<Value>, Vec<(u64, QuoteKind, Value)>)
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    if let Some(batch) = request.as_array() {
        if batch.is_empty() {
            return (
                Some(json_rpc_error(Value::Null, -32600, "Invalid Request")),
                Vec::new(),
            );
        }
        if batch.len() > MAX_RPC_BATCH_SIZE {
            return (
                Some(json_rpc_error(Value::Null, -32600, "Batch limit exceeded")),
                Vec::new(),
            );
        }

        let mut responses = Vec::new();
        let mut notifications = Vec::new();
        for request in batch {
            let result =
                dispatch_request(request, state, subscriptions, next_subscription_id).await;
            if let Some(response) = result.response {
                responses.push(response);
            }
            if let Some(notification) = result.initial_notification {
                notifications.push(notification);
            }
        }
        return (
            (!responses.is_empty()).then(|| Value::Array(responses)),
            notifications,
        );
    }

    let result = dispatch_request(&request, state, subscriptions, next_subscription_id).await;
    (
        result.response,
        result.initial_notification.into_iter().collect(),
    )
}

async fn dispatch_request<R, V>(
    request: &Value,
    state: &ApiState<R, V>,
    subscriptions: &mut BTreeMap<u64, QuoteSubscription>,
    next_subscription_id: &mut u64,
) -> DispatchResult
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let Some(object) = request.as_object() else {
        return DispatchResult {
            response: Some(json_rpc_error(Value::Null, -32600, "Invalid Request")),
            initial_notification: None,
        };
    };
    let request_id = object.get("id").cloned();
    let has_id = object.contains_key("id");
    let response_id = request_id.clone().unwrap_or(Value::Null);

    let Some(version) = object.get("jsonrpc").and_then(Value::as_str) else {
        return invalid_request(response_id);
    };
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return invalid_request(response_id);
    };
    if version != "2.0" {
        return invalid_request(response_id);
    }
    if has_id
        && !request_id
            .as_ref()
            .is_some_and(|id| id.is_null() || id.is_string() || id.is_number())
    {
        return DispatchResult {
            response: Some(json_rpc_error(Value::Null, -32600, "Invalid Request")),
            initial_notification: None,
        };
    }

    let params = object.get("params");
    let result: Result<(Value, Option<(u64, QuoteKind, Value)>), RpcError> = match method {
        "rpc.ping" => Ok((json!({ "pong": true }), None)),
        "mint_quote.get" | "melt_quote.get" => {
            let kind = if method == "mint_quote.get" {
                QuoteKind::Mint
            } else {
                QuoteKind::Melt
            };
            match quote_id_param(params) {
                Ok(quote_id) => get_quote_value(state, kind, quote_id)
                    .await
                    .map(|quote| (quote, None)),
                Err(error) => Err(error),
            }
        }
        "mint_quote.subscribe" | "melt_quote.subscribe" => {
            let kind = if method == "mint_quote.subscribe" {
                QuoteKind::Mint
            } else {
                QuoteKind::Melt
            };
            match quote_id_param(params) {
                Err(error) => Err(error),
                Ok(_quote_id) if subscriptions.len() >= MAX_SUBSCRIPTIONS_PER_SOCKET => {
                    Err(RpcError::new(-32001, "Subscription limit reached"))
                }
                Ok(quote_id) => match get_quote_value(state, kind, quote_id.clone()).await {
                    Err(error) => Err(error),
                    Ok(quote) => {
                        let Ok(permit) = std::sync::Arc::clone(&state.websocket_subscriptions)
                            .try_acquire_owned()
                        else {
                            return DispatchResult {
                                response: has_id.then(|| {
                                    json_rpc_error(
                                        response_id,
                                        -32001,
                                        "Mint subscription capacity reached",
                                    )
                                }),
                                initial_notification: None,
                            };
                        };
                        let subscription_id = *next_subscription_id;
                        let Some(next_id) = next_subscription_id.checked_add(1) else {
                            return DispatchResult {
                                response: has_id.then(|| {
                                    json_rpc_error(
                                        response_id,
                                        -32603,
                                        "Could not allocate subscription",
                                    )
                                }),
                                initial_notification: None,
                            };
                        };
                        *next_subscription_id = next_id;
                        subscriptions.insert(
                            subscription_id,
                            QuoteSubscription {
                                kind,
                                quote_id,
                                last_value: quote.clone(),
                                _permit: permit,
                            },
                        );
                        Ok((
                            json!({ "subscription_id": subscription_id }),
                            Some((subscription_id, kind, quote)),
                        ))
                    }
                },
            }
        }
        "subscription.unsubscribe" => match subscription_id_param(params) {
            Ok(subscription_id) => Ok((
                json!({ "unsubscribed": subscriptions.remove(&subscription_id).is_some() }),
                None,
            )),
            Err(error) => Err(error),
        },
        _ => Err(RpcError::new(-32601, "Method not found")),
    };

    let (response_value, initial_notification) = match result {
        Ok((value, notification)) => (
            json!({ "jsonrpc": "2.0", "id": response_id, "result": value }),
            notification,
        ),
        Err(error) => (rpc_error_value(response_id, error), None),
    };
    let response = has_id.then_some(response_value);

    DispatchResult {
        response,
        initial_notification,
    }
}

fn invalid_request(id: Value) -> DispatchResult {
    DispatchResult {
        response: Some(json_rpc_error(id, -32600, "Invalid Request")),
        initial_notification: None,
    }
}

fn quote_id_param(params: Option<&Value>) -> Result<String, RpcError> {
    let quote_id = params
        .and_then(Value::as_object)
        .and_then(|params| params.get("quote_id"))
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Expected params.quote_id as a string"))?;
    if quote_id.is_empty() || quote_id.len() > 256 {
        return Err(RpcError::invalid_params(
            "quote_id length must be between 1 and 256 bytes",
        ));
    }
    Ok(quote_id.to_owned())
}

fn subscription_id_param(params: Option<&Value>) -> Result<u64, RpcError> {
    params
        .and_then(Value::as_object)
        .and_then(|params| params.get("subscription_id"))
        .and_then(Value::as_u64)
        .ok_or_else(|| RpcError::invalid_params("Expected params.subscription_id as an integer"))
}

async fn get_quote_value<R, V>(
    state: &ApiState<R, V>,
    kind: QuoteKind,
    quote_id: String,
) -> Result<Value, RpcError>
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let value = match kind {
        QuoteKind::Mint => {
            let engine = std::sync::Arc::clone(&state.engine);
            let quote = spawn_blocking_api(move || engine.get_mint_quote(&quote_id))
                .await
                .map_err(rpc_error_from_api)?;
            serde_json::to_value(quote)
        }
        QuoteKind::Melt => {
            let engine = std::sync::Arc::clone(&state.engine);
            let quote = spawn_blocking_api(move || engine.get_melt_quote(&quote_id))
                .await
                .map_err(rpc_error_from_api)?;
            serde_json::to_value(quote)
        }
    };
    value.map_err(|_| RpcError::new(-32603, "Could not serialize quote"))
}

fn rpc_error_from_api(error: ApiError) -> RpcError {
    if error.status == StatusCode::NOT_FOUND || error.code == codes::NOT_FOUND {
        RpcError::new(-32004, error.detail)
    } else {
        RpcError::new(-32000, error.detail)
    }
}

async fn refresh_subscriptions<R, V>(
    socket: &mut WebSocket,
    state: &ApiState<R, V>,
    subscriptions: &mut BTreeMap<u64, QuoteSubscription>,
) -> bool
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let queries: Vec<(u64, QuoteKind, String)> = subscriptions
        .iter()
        .map(|(id, sub)| (*id, sub.kind, sub.quote_id.clone()))
        .collect();
    let engine = std::sync::Arc::clone(&state.engine);
    let snapshots = match spawn_blocking_join(move || {
        queries
            .into_iter()
            .map(|(subscription_id, kind, quote_id)| {
                let value = match kind {
                    QuoteKind::Mint => match engine.get_mint_quote(&quote_id) {
                        Ok(quote) => serde_json::to_value(quote).map_err(|_| None),
                        Err(FedError::NotFound(detail)) => Err(Some(detail)),
                        Err(_) => Err(None),
                    },
                    QuoteKind::Melt => match engine.get_melt_quote(&quote_id) {
                        Ok(quote) => serde_json::to_value(quote).map_err(|_| None),
                        Err(FedError::NotFound(detail)) => Err(Some(detail)),
                        Err(_) => Err(None),
                    },
                };
                (subscription_id, value)
            })
            .collect::<Vec<_>>()
    })
    .await
    {
        Ok(snapshots) => snapshots,
        Err(_) => return true,
    };

    let mut remove = Vec::new();
    for (subscription_id, result) in snapshots {
        match result {
            Ok(quote) => {
                let Some(subscription) = subscriptions.get_mut(&subscription_id) else {
                    continue;
                };
                if quote != subscription.last_value {
                    subscription.last_value = quote.clone();
                    if send_json(
                        socket,
                        quote_notification(subscription_id, subscription.kind, quote),
                    )
                    .await
                    .is_err()
                    {
                        return false;
                    }
                }
            }
            Err(Some(message)) => {
                remove.push(subscription_id);
                if send_json(
                    socket,
                    json!({
                        "jsonrpc": "2.0",
                        "method": "subscription.error",
                        "params": {
                            "subscription_id": subscription_id,
                            "error": { "code": -32004, "message": message }
                        }
                    }),
                )
                .await
                .is_err()
                {
                    return false;
                }
            }
            Err(None) => {}
        }
    }
    for subscription_id in remove {
        subscriptions.remove(&subscription_id);
    }
    true
}

fn quote_notification(subscription_id: u64, kind: QuoteKind, quote: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": kind.update_method(),
        "params": {
            "subscription_id": subscription_id,
            "quote": quote
        }
    })
}

fn json_rpc_error(id: Value, code: i64, message: &str) -> Value {
    rpc_error_value(id, RpcError::new(code, message))
}

fn rpc_error_value(id: Value, error: RpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": error.code,
            "message": error.message
        }
    })
}

async fn send_json(socket: &mut WebSocket, value: Value) -> Result<(), axum::Error> {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| {
        json_rpc_error(Value::Null, -32603, "Could not serialize response").to_string()
    });
    socket.send(Message::Text(text.into())).await
}
