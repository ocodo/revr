# Installing as a systemd service

## Build

The `just` task runner is optional. Build the release binary with either:

```sh
just release
# or, without just:
cargo build --release
```

`just build` runs the formatting and check tasks before a debug build.

## Install

Install it:

```sh
sudo install -m 755 target/release/revr /usr/bin/revr
```

Create `/etc/systemd/system/revr.service`:

Adjust the repository paths in the unit file if your checkout is in a different location.

```ini
[Unit]
Description=revr reverse proxy
After=network.target
Wants=network.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/mnt/home-ext/workspace/revr
ExecStart=/usr/bin/revr /mnt/home-ext/workspace/revr/proxy.yaml
Environment=RUST_LOG=revr=info
Environment=REVR_LOG=/mnt/home-ext/workspace/revr/revr.log
Restart=on-failure
RestartSec=5s
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

Reload systemd and enable the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now revr
```
