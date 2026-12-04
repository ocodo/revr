test:
    cargo test

fmt:
    cargo fmt -- --check

fmt-fix:
    cargo fmt

check:
    cargo check

build: fmt check
    cargo build

release:
    cargo build --release

install: release
    sudo install -m 755 target/release/revr /usr/bin/revr

