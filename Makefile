.PHONY: all check format test clean lint test-integration

all: check format lint

check:
	cargo check --all --tests --all-features

format:
	cargo fmt --all

test:
	cargo test --tests --all

clean:
	cargo clean

lint:
	cargo clippy --all-targets --all-features -- -D warnings