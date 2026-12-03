use axum::{
    body::Body,
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, Request, Response, StatusCode, Uri},
    response::IntoResponse,
    routing::any,
    Router,
};
use futures_util::TryStreamExt;
use reqwest::Client;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::Instant,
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

pub fn router(state: Arc<AppState>, scheme: &'static str) -> Router {
    Router::new()
        .fallback(any(proxy))
        .with_state(RouterState { app: state, scheme })
}

pub fn redirect_router(
    state: Arc<AppState>,
    https_port: u16,
    http_whitelist: Vec<String>,
) -> Router {
    let http_whitelist = http_whitelist
        .into_iter()
        .map(|host| host.to_ascii_lowercase())
        .collect::<HashSet<_>>();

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

fn is_http_whitelisted(headers: &HeaderMap, uri: &Uri, http_whitelist: &HashSet<String>) -> bool {
    request_hostname(headers, uri).is_some_and(|hostname| http_whitelist.contains(&hostname))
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
