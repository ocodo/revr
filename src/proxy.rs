use axum::{
    body::Body,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, FromRequestParts, State,
    },
    http::{header, HeaderMap, Request, Response, StatusCode, Uri},
    response::IntoResponse,
    routing::any,
    Router,
};
use futures_util::{SinkExt, StreamExt, TryStreamExt};
use reqwest::Client;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::Instant,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message as TungsteniteMessage},
};

use crate::config::Config;

#[derive(Clone)]
pub struct AppState {
    pub client: Client,
    pub routes: HashMap<String, SocketAddr>,
}

#[derive(Clone)]
struct RouterState {
    app: Arc<AppState>,
    scheme: &'static str,
    websocket_whitelist: Arc<HashSet<String>>,
}

impl AppState {
    pub fn new(config: &Config) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let routes = config.routes().into_iter().collect();

        Ok(Self { client, routes })
    }
}

pub fn router(
    state: Arc<AppState>,
    scheme: &'static str,
    websocket_whitelist: Vec<String>,
) -> Router {
    Router::new().fallback(any(proxy)).with_state(RouterState {
        app: state,
        scheme,
        websocket_whitelist: Arc::new(normalize_hosts(websocket_whitelist)),
    })
}

pub fn redirect_router(
    state: Arc<AppState>,
    https_port: u16,
    http_whitelist: Vec<String>,
    websocket_whitelist: Vec<String>,
) -> Router {
    let http_whitelist = http_whitelist
        .into_iter()
        .map(|host| host.to_ascii_lowercase())
        .collect::<HashSet<_>>();
    let websocket_whitelist = Arc::new(normalize_hosts(websocket_whitelist));

    Router::new()
        .fallback(any(
            move |State(state): State<Arc<AppState>>,
                  ConnectInfo(peer): ConnectInfo<SocketAddr>,
                  request: Request<Body>| async move {
                if is_http_whitelisted(request.headers(), request.uri(), &http_whitelist) {
                    return proxy(
                        State(RouterState {
                            app: state,
                            scheme: "http",
                            websocket_whitelist: websocket_whitelist.clone(),
                        }),
                        ConnectInfo(peer),
                        request,
                    )
                    .await;
                }

                redirect_to_https(state, https_port, request).await
            },
        ))
        .with_state(state)
}

fn request_hostname(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    let authority = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| uri.authority().map(|value| value.as_str()))?;

    let authority = authority.parse::<axum::http::uri::Authority>().ok()?;
    let hostname = authority.host().trim_end_matches('.').to_ascii_lowercase();

    (!hostname.is_empty()).then_some(hostname)
}

fn normalize_hosts(hosts: Vec<String>) -> HashSet<String> {
    hosts
        .into_iter()
        .map(|host| host.to_ascii_lowercase())
        .collect()
}

fn is_http_whitelisted(headers: &HeaderMap, uri: &Uri, http_whitelist: &HashSet<String>) -> bool {
    request_hostname(headers, uri).is_some_and(|hostname| http_whitelist.contains(&hostname))
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    header_has_token(headers, &header::CONNECTION, "upgrade")
        && header_has_token(headers, &header::UPGRADE, "websocket")
}

fn header_has_token(headers: &HeaderMap, name: &axum::http::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case(token))
}

async fn error_response(status: StatusCode, message: &'static str) -> Response<Body> {
    let path = format!("./errors/{}.html", status.as_u16());

    if let Ok(contents) = tokio::fs::read(path).await {
        return Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::from(contents))
            .unwrap();
    }

    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(message))
        .unwrap()
}

async fn redirect_to_https(
    state: Arc<AppState>,
    https_port: u16,
    request: Request<Body>,
) -> Response<Body> {
    let hostname = match request_hostname(request.headers(), request.uri()) {
        Some(hostname) => hostname,
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "Missing or invalid hostname",
            )
            .await;
        }
    };

    if !state.routes.contains_key(&hostname) {
        return error_response(
            StatusCode::NOT_FOUND,
            "No matching virtual host",
        )
        .await;
    }

    let path = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");

    let location = if https_port == 443 {
        format!("https://{}{}", hostname, path)
    } else {
        format!("https://{}:{}{}", hostname, https_port, path)
    };

    tracing::info!(
        host = %hostname,
        location = %location,
        "Redirecting HTTP to HTTPS"
    );

    (
        StatusCode::PERMANENT_REDIRECT,
        [(header::LOCATION, location)],
    )
        .into_response()
}

async fn proxy(
    State(state): State<RouterState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response<Body> {
    let started = Instant::now();
    let (parts, body) = request.into_parts();

    let hostname = match request_hostname(&parts.headers, &parts.uri) {
        Some(hostname) => hostname,
        None => {
            tracing::warn!(peer = %peer, "Missing or invalid hostname");
            return error_response(
                StatusCode::BAD_REQUEST,
                "Missing or invalid hostname",
            )
            .await;
        }
    };

    let upstream = match state.app.routes.get(&hostname) {
        Some(upstream) => *upstream,
        None => {
            tracing::warn!(
                peer = %peer,
                host = %hostname,
                "No matching virtual host"
            );
            return error_response(
                StatusCode::NOT_FOUND,
                "No matching virtual host",
            )
            .await;
        }
    };

    if is_websocket_upgrade(&parts.headers) {
        if !state.websocket_whitelist.contains(&hostname) {
            tracing::warn!(peer = %peer, host = %hostname, "WebSocket route is not whitelisted");
            return error_response(
                StatusCode::FORBIDDEN,
                "WebSocket not enabled for this virtual host",
            )
            .await;
        }

        return proxy_websocket(state, peer, parts, upstream, hostname).await;
    }

    let method = parts.method;
    let uri = parts.uri;
    let headers = parts.headers;

    let path = uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");

    let target = format!("http://{}{}", upstream, path);

    tracing::info!(
        peer = %peer,
        scheme = state.scheme,
        host = %hostname,
        method = %method,
        uri = %uri,
        upstream = %upstream,
        "Proxying request"
    );

    let request_body =
        reqwest::Body::wrap_stream(body.into_data_stream().map_err(std::io::Error::other));

    let upstream_response = match state
        .app
        .client
        .request(method, &target)
        .headers(headers)
        .body(request_body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            tracing::error!(
                peer = %peer,
                host = %hostname,
                upstream = %target,
                elapsed_ms = started.elapsed().as_millis(),
                error = %error,
                "Upstream request failed"
            );

            return error_response(
                StatusCode::BAD_GATEWAY,
                "Upstream unavailable",
            )
            .await;
        }
    };

    let status = upstream_response.status();
    let headers = upstream_response.headers().clone();

    tracing::info!(
        peer = %peer,
        host = %hostname,
        upstream = %target,
        status = %status,
        elapsed_ms = started.elapsed().as_millis(),
        "Upstream response"
    );

    let response_body = Body::from_stream(
        upstream_response
            .bytes_stream()
            .map_err(std::io::Error::other),
    );

    let mut response = Response::new(response_body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;

    response
}

async fn proxy_websocket(
    state: RouterState,
    peer: SocketAddr,
    mut parts: axum::http::request::Parts,
    upstream: SocketAddr,
    hostname: String,
) -> Response<Body> {
    let websocket = match WebSocketUpgrade::from_request_parts(&mut parts, &state.app).await {
        Ok(websocket) => websocket,
        Err(rejection) => return rejection.into_response(),
    };

    let path = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    let target = format!("ws://{}{}", upstream, path);
    let mut upstream_request = match target.clone().into_client_request() {
        Ok(request) => request,
        Err(error) => {
            tracing::error!(
                peer = %peer,
                host = %hostname,
                upstream = %upstream,
                error = %error,
                "Cannot build upstream WebSocket request"
            );
            return error_response(StatusCode::BAD_GATEWAY, "WebSocket upstream unavailable").await;
        }
    };

    for (name, value) in &parts.headers {
        if matches!(
            name.as_str(),
            "host"
                | "connection"
                | "upgrade"
                | "sec-websocket-key"
                | "sec-websocket-version"
                | "sec-websocket-extensions"
                | "sec-websocket-protocol"
        ) {
            continue;
        }
        upstream_request
            .headers_mut()
            .append(name.clone(), value.clone());
    }

    if let Some(host) = parts.headers.get(header::HOST) {
        upstream_request
            .headers_mut()
            .insert(header::HOST, host.clone());
    }
    let protocol_header = axum::http::HeaderName::from_static("sec-websocket-protocol");
    if let Some(protocols) = parts.headers.get(&protocol_header) {
        upstream_request
            .headers_mut()
            .insert(&protocol_header, protocols.clone());
    }

    tracing::info!(
        peer = %peer,
        host = %hostname,
        scheme = state.scheme,
        upstream = %target,
        "Proxying WebSocket upgrade"
    );

    let (upstream_socket, upstream_response) = match connect_async(upstream_request).await {
        Ok(connection) => connection,
        Err(tokio_tungstenite::tungstenite::Error::Http(upstream_response)) => {
            let body = upstream_response
                .body()
                .as_ref()
                .map(|body| body.to_vec())
                .unwrap_or_default();
            let mut response = Response::new(Body::from(body));
            *response.status_mut() = upstream_response.status();
            *response.headers_mut() = upstream_response.headers().clone();
            return response;
        }
        Err(error) => {
            tracing::error!(
                peer = %peer,
                host = %hostname,
                upstream = %target,
                error = %error,
                "Upstream WebSocket connection failed"
            );
            return error_response(StatusCode::BAD_GATEWAY, "WebSocket upstream unavailable").await;
        }
    };

    let selected_protocol = upstream_response
        .headers()
        .get(&protocol_header)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);

    let on_upgrade = match selected_protocol {
        Some(protocol) => websocket.protocols([protocol]),
        None => websocket,
    };

    on_upgrade.on_upgrade(move |client_socket| async move {
        relay_websockets(client_socket, upstream_socket).await;
    })
}

type UpstreamWebSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn relay_websockets(client: WebSocket, upstream: UpstreamWebSocket) {
    let (mut client_sink, mut client_stream) = client.split();
    let (mut upstream_sink, mut upstream_stream) = upstream.split();

    let client_to_upstream = async {
        while let Some(message) = client_stream.next().await {
            match message {
                Ok(message) => {
                    if upstream_sink
                        .send(to_upstream_message(message))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(error) => {
                    tracing::debug!(error = %error, "Client WebSocket read failed");
                    break;
                }
            }
        }
        let _ = upstream_sink.close().await;
    };

    let upstream_to_client = async {
        while let Some(message) = upstream_stream.next().await {
            match message {
                Ok(message) => {
                    if client_sink.send(to_client_message(message)).await.is_err() {
                        break;
                    }
                }
                Err(error) => {
                    tracing::debug!(error = %error, "Upstream WebSocket read failed");
                    break;
                }
            }
        }
        let _ = client_sink.close().await;
    };

    tokio::select! {
        _ = client_to_upstream => {}
        _ = upstream_to_client => {}
    }
}

fn to_upstream_message(message: Message) -> TungsteniteMessage {
    match message {
        Message::Text(text) => TungsteniteMessage::Text(text.to_string().into()),
        Message::Binary(bytes) => TungsteniteMessage::Binary(bytes),
        Message::Ping(bytes) => TungsteniteMessage::Ping(bytes),
        Message::Pong(bytes) => TungsteniteMessage::Pong(bytes),
        Message::Close(frame) => TungsteniteMessage::Close(frame.map(|frame| {
            tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: frame.code.into(),
                reason: frame.reason.to_string().into(),
            }
        })),
    }
}

fn to_client_message(message: TungsteniteMessage) -> Message {
    match message {
        TungsteniteMessage::Text(text) => Message::Text(text.to_string().into()),
        TungsteniteMessage::Binary(bytes) => Message::Binary(bytes),
        TungsteniteMessage::Ping(bytes) => Message::Ping(bytes),
        TungsteniteMessage::Pong(bytes) => Message::Pong(bytes),
        TungsteniteMessage::Close(frame) => {
            Message::Close(frame.map(|frame| axum::extract::ws::CloseFrame {
                code: frame.code.into(),
                reason: frame.reason.to_string().into(),
            }))
        }
        TungsteniteMessage::Frame(_) => unreachable!("raw frames are not emitted by tungstenite"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn echo_websocket(websocket: WebSocketUpgrade) -> Response<Body> {
        websocket.on_upgrade(|mut socket| async move {
            while let Some(Ok(message)) = socket.next().await {
                let is_close = matches!(message, Message::Close(_));
                if socket.send(message).await.is_err() || is_close {
                    break;
                }
            }
        })
    }

    #[test]
    fn http_whitelist_matches_exact_host_ignoring_case_and_port() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "Couchbox.hub:80".parse().unwrap());
        let uri = Uri::from_static("/");
        let whitelist = HashSet::from(["couchbox.hub".to_string()]);

        assert!(is_http_whitelisted(&headers, &uri, &whitelist));
    }

    #[test]
    fn http_whitelist_does_not_match_other_hosts() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "other.couchbox.hub".parse().unwrap());
        let uri = Uri::from_static("/");
        let whitelist = HashSet::from(["couchbox.hub".to_string()]);

        assert!(!is_http_whitelisted(&headers, &uri, &whitelist));
    }

    #[test]
    fn websocket_upgrade_detection_accepts_connection_tokens() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, "keep-alive, Upgrade".parse().unwrap());
        headers.insert(header::UPGRADE, "WebSocket".parse().unwrap());

        assert!(is_websocket_upgrade(&headers));
    }

    #[tokio::test]
    async fn websocket_whitelist_relays_frames_and_keeps_http_redirect_policy() {
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_app = Router::new()
            .route("/socket", axum::routing::get(echo_websocket))
            .route(
                "/reject",
                axum::routing::get(|| async {
                    (
                        StatusCode::UNAUTHORIZED,
                        "WebSocket authentication required",
                    )
                }),
            );
        let upstream_task = tokio::spawn(async move {
            axum::serve(upstream_listener, upstream_app).await.unwrap();
        });

        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let state = Arc::new(AppState {
            client: Client::new(),
            routes: HashMap::from([
                ("ws.test".to_string(), upstream_addr),
                ("wss-only.test".to_string(), upstream_addr),
                ("no-ws.test".to_string(), upstream_addr),
            ]),
        });
        let proxy_app = redirect_router(
            state,
            443,
            vec!["ws.test".to_string(), "no-ws.test".to_string()],
            vec!["ws.test".to_string(), "wss-only.test".to_string()],
        );
        let proxy_task = tokio::spawn(async move {
            axum::serve(
                proxy_listener,
                proxy_app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let mut request = format!("ws://{proxy_addr}/socket")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::HOST, "ws.test".parse().unwrap());
        let (mut websocket, _) = connect_async(request).await.unwrap();
        websocket
            .send(TungsteniteMessage::Text("round trip".into()))
            .await
            .unwrap();
        let message = tokio::time::timeout(Duration::from_secs(2), websocket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(message.into_text().unwrap(), "round trip");

        let mut request = format!("ws://{proxy_addr}/socket")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::HOST, "wss-only.test".parse().unwrap());
        let error = match connect_async(request).await {
            Ok(_) => panic!("plain WebSocket unexpectedly bypassed HTTPS redirection"),
            Err(error) => error,
        };
        match error {
            tokio_tungstenite::tungstenite::Error::Http(response) => {
                assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
            }
            error => panic!("expected redirect response, got {error}"),
        }

        let mut request = format!("ws://{proxy_addr}/socket")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::HOST, "no-ws.test".parse().unwrap());
        let error = match connect_async(request).await {
            Ok(_) => panic!("unlisted WebSocket route unexpectedly accepted an upgrade"),
            Err(error) => error,
        };
        match error {
            tokio_tungstenite::tungstenite::Error::Http(response) => {
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
            }
            error => panic!("expected forbidden response, got {error}"),
        }

        let mut request = format!("ws://{proxy_addr}/reject")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::HOST, "ws.test".parse().unwrap());
        let error = match connect_async(request).await {
            Ok(_) => panic!("upstream rejection unexpectedly completed a WebSocket upgrade"),
            Err(error) => error,
        };
        match error {
            tokio_tungstenite::tungstenite::Error::Http(response) => {
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            }
            error => panic!("expected upstream rejection, got {error}"),
        }

        proxy_task.abort();
        upstream_task.abort();
    }
}
