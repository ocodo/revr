# Revr

A lightweight HTTP/HTTPS reverse proxy written in Rust. Routes requests to local services based on their hostname, with built-in TLS termination and HTTP-to-HTTPS redirection.

Revr is HTTPS-first: HTTP redirects to HTTPS by default. Add individual routes to `listen.http_whitelist` to allow plain HTTP, or set `listen.https_redirect: false` to disable redirects globally.

## Installation

    git clone https://github.com/your-username/revr.git
    cd revr

For an interactive toolchain check, Just installation, and `revr.yaml` setup, run:

    ./setup.sh

Enter each service and its local port together, one per line, using `:` or `=`, for example `books:13378` or `music=4533`.

Build the release binary:

    cargo build --release

## Configuration

Revr is for one machine running several local services. Give each service a name under a local suffix such as `.hub`; Revr sends requests for that name to the service's port on the same machine.

Create `revr.yaml`:

    system:
      tld: hub

    names:
      books: 13378
      music: 4533
      web: 8080

    tls:
      cert: "./certs/revr-server.crt"
      key: "./certs/revr-server.key"
      # Optional: enables automatic SAN leaf generation/refresh.
      # The CA subject CN must match system.tld.
      # ca_cert: "./certs/ca.crt"
      # ca_key: "./certs/ca.key"

### Required settings

- `system.tld`: Local suffix for virtual hosts.
- `names`: Maps service names under that suffix to ports on this machine.
- `tls.cert`: Path to TLS certificate (PEM).
- `tls.key`: Path to TLS private key (PEM).
- `tls.ca_cert` and `tls.ca_key`: Optional CA certificate and matching private key. When configured, the CA must be trusted by the machine's OpenSSL trust store, have `CA:TRUE`, and have a subject `CN` matching `system.tld`; any present key-usage extension must permit certificate signing. A trusted legacy CA without that extension is accepted with an advisory warning; no immediate action is required.

For a local certificate authority and SAN-bearing certificate for these `.hub` names, see the [OpenSSL TLS guide](TLS.md).

The configuration above makes Revr route these names to local ports:

| Hostname | Upstream |
|---|---|
| books.hub | 127.0.0.1:13378 |
| music.hub | 127.0.0.1:4533 |
| web.hub | 127.0.0.1:8080 |

### Optional settings

`listen` controls the listening address and ports. Its defaults are:

    listen:
      address: "0.0.0.0"
      http_port: 80
      https_port: 443
      https_redirect: true
      http_whitelist: ["web"]
      websocket_whitelist: ["music", "web"]

- `http_whitelist`: Names from `names` that should be proxied over HTTP without redirect. They remain available over HTTPS too. Defaults to an empty list, so HTTPS redirection is enabled for every route.
- `websocket_whitelist`: Names from `names` allowed to upgrade to WebSockets; defaults to an empty list. With `https_redirect: true`, a route must also be in `http_whitelist` to use plain `ws://`; otherwise clients should use `wss://`. Other routes reject upgrades.

## Usage

Start with the default configuration:

    ./target/release/revr

Show command-line help or version:

    ./target/release/revr --help
    ./target/release/revr --version

Test the configuration, certificate/key pair, route SANs, and system-wide OpenSSL trust without starting listeners or writing files:

    ./target/release/revr --test
    ./target/release/revr -t

Specify a configuration file:

    ./target/release/revr /etc/revr/revr.yaml

Alternatively, set `REVR_CONFIG`.

Configuration priority: command-line argument, `REVR_CONFIG`, then `revr.yaml`.

## DNS

Make the names resolve to the machine running Revr. Revr uses the requested hostname to choose the local service port; DNS should point to Revr, not directly to each service.

If your local DNS server supports wildcard records, point `*.hub` at Revr's machine. Otherwise, add individual records for `books.hub`, `music.hub`, and `web.hub`.

For testing on the same machine, add entries to `/etc/hosts`:

    127.0.0.1 books.hub
    127.0.0.1 music.hub
    127.0.0.1 web.hub

For other devices on your network, point those names at the Revr machine's LAN address instead of `127.0.0.1`.

## Logging

Logs are written to stderr and `./revr.log` by default.

Customize the log file and log level:

    REVR_LOG=/var/log/revr.log RUST_LOG=debug ./target/release/revr

## Notes

- Upstream services must listen on localhost.
- TLS terminates at Revr; upstream connections use HTTP.
- Configure both `tls.ca_cert` and `tls.ca_key` to enable startup generation and refresh of SAN certificates. Keep the CA private key protected and readable only by Revr's service user.
- HTTP-to-HTTPS redirection can be disabled with `https_redirect: false`.
- Configuration changes require a restart.
- WebSocket extension negotiation is not supported.

# HTML Errors

A simple, single-file HTML error page can be placed in `$PWD/errors`, named after its HTTP status code (e.g. `404.html`, `502.html`).

This is deliberately minimal. It should not be taken as an indication that Revr offers static file serving or any other general-purpose web serving features.

It may even have been a mistake to add this feature. Someone will inevitably want a configurable directory, without necessarily knowing what a symlink is for. Someone else will want CSS, images, and a complete asset pipeline for their error pages.

To that and other scope creep, I say no.

Revr is simple and plain on purpose. One host, a bunch of names, local upstreams. That's the idea, the execution and the purpose.

If you want it to do more, ask Claude for something else.
