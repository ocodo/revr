
default:
    @just --list

build:
    cargo build --release

run:
    cargo run --release

check:
    cargo check

fmt:
    cargo fmt -- --check

fmt-fix:
    cargo fmt

clean:
    cargo clean

install:
    cargo install --path .
