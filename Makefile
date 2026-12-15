.PHONY: build test lint run app stack

build:
	cargo build --release

test:
	cargo test --workspace

lint:
	cargo clippy --workspace --all-targets -- -D warnings

run:
	cargo run --release -p freewill-bridge

app:
	cd app && swift run FreefallApp

stack: build
	@set -e; \
	trap 'kill $$BRIDGE_PID 2>/dev/null || true' EXIT INT TERM; \
	./target/release/freewill-bridge & \
	BRIDGE_PID=$$!; \
	sleep 0.4; \
	cd app && swift run FreefallApp
