# Revr

A lightweight HTTP/HTTPS reverse proxy written in Rust. Routes requests to local services based on their hostname, with built-in TLS termination and HTTP-to-HTTPS redirection.

## Installation

    git clone https://github.com/your-username/revr.git
    cd revr
    cargo build --release

## Configuration

Create `proxy.yaml`:

    system:
      tld: example.com

    names:
      api: 3000
      web: 8080

    tls:
      cert: "./certs/cert.pem"
      key: "./certs/key.pem"

### Required settings

- `system.tld`: Base domain for virtual hosts.
- `names`: Maps subdomains to local service ports.
- `tls.cert`: Path to TLS certificate (PEM).
- `tls.key`: Path to TLS private key (PEM).

The configuration above creates these routes:

| Hostname | Upstream |
|---|---|
| api.example.com | 127.0.0.1:3000 |
| web.example.com | 127.0.0.1:8080 |

### Optional settings

`listen` controls the listening address and ports. Its defaults are:

    listen:
      address: "0.0.0.0"
      http_port: 80
      https_port: 443
      https_redirect: true
      http_whitelist: ["api"]
      websocket_whitelist: ["api", "web"]

- `http_whitelist`: Route names from `[names]` that should be proxied over HTTP without redirect. They remain available over HTTPS too. Defaults to an empty list, so HTTPS redirection is enabled for every route.
- `websocket_whitelist`: Route names from `[names]` allowed to upgrade to WebSockets; defaults to an empty list. With `https_redirect = true`, a route must also be in `http_whitelist` to use plain `ws://`; otherwise clients should use `wss://`. Other routes reject upgrades.

## Usage

Start with the default configuration:

    ./target/release/revr

Show command-line help or version:

    ./target/release/revr --help
    ./target/release/revr --version

Specify a configuration file:

    ./target/release/revr /etc/revr/proxy.yaml

Alternatively, set `REVR_CONFIG`.

Configuration priority: command-line argument, `REVR_CONFIG`, then `proxy.yaml`.

## DNS

Point your domain and subdomains to the server running Revr.

For example, configure an A record for `*.example.com` pointing to your server IP.

For local development, add entries to `/etc/hosts`:

    127.0.0.1 api.example.com
    127.0.0.1 web.example.com

## Logging

Logs are written to stderr and `./revr.log` by default.

Customize the log file and log level:

    REVR_LOG=/var/log/revr.log RUST_LOG=debug ./target/release/revr

## Notes

- Upstream services must listen on localhost.
- TLS terminates at Revr; upstream connections use HTTP.
- HTTP-to-HTTPS redirection can be disabled with `https_redirect: false`.
- Configuration changes require a restart.
- WebSocket extension negotiation and automatic certificate management are not supported.

# HTML Errors

A simple, single-file HTML error page can be placed in `$PWD/errors`, named after its HTTP status code (e.g. `404.html`, `502.html`).

This is deliberately minimal. It should not be taken as an indication that Revr offers static file serving or any other general-purpose web serving features.

It may even have been a mistake to add this feature. Someone will inevitably want a configurable directory, without necessarily knowing what a symlink is for. Someone else will want CSS, images, and a complete asset pipeline for their error pages.

To that and other scope creep, I say no.

Revr is simple and plain on purpose. One host, a bunch of names, local upstreams. That's the idea, the execution and the purpose.

If you want it to do more, ask Claude for something else.
