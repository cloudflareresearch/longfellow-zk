.PHONY: build clippy fmt fmt-write test check clean

build:
	cargo build --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --check --all

fmt-write:
	cargo fmt --all

test:
	cargo test --workspace

check: fmt clippy test

clean:
	cargo clean
