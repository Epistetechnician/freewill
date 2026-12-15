.PHONY: build test lint run app agent stack stack-ollama stack-tor web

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

stack-ollama: build
	@set -e; \
	trap 'kill $$BRIDGE_PID 2>/dev/null || true' EXIT INT TERM; \
	FREEWILL_LLM_BASE_URL=$${FREEWILL_LLM_BASE_URL:-http://127.0.0.1:11434/v1} \
	FREEWILL_MODEL=$${FREEWILL_MODEL:-qwen2.5:7b} \
	./target/release/freewill-bridge & \
	BRIDGE_PID=$$!; \
	sleep 0.4; \
	cd app && swift run FreefallApp

stack-tor: build
	@set -e; \
	LUNAR_BIN=$${LUNARPROXY_BIN:-/tmp/freefall-e2e/lunarproxy/lunarproxy}; \
	test -x "$$LUNAR_BIN" || (echo "Set LUNARPROXY_BIN to your patched lunarproxy binary" && exit 1); \
	trap 'kill $$LUNAR_PID $$BRIDGE_PID 2>/dev/null || true' EXIT INT TERM; \
	"$$LUNAR_BIN" config --zkapi-mode none --transport tor --direct-api-url https://api.openai.com/v1 --api-key "$${OPENAI_API_KEY}" --listen 127.0.0.1:8790 >/dev/null; \
	"$$LUNAR_BIN" start & \
	LUNAR_PID=$$!; \
	sleep 1.0; \
	FREEWILL_SEND_PIXELS=$${FREEWILL_SEND_PIXELS:-0} \
	FREEWILL_LLM_API_KEY="$${OPENAI_API_KEY}" \
	./target/release/freewill-bridge & \
	BRIDGE_PID=$$!; \
	sleep 0.4; \
	cd app && swift run FreefallApp

web:
	@echo "Serving Freewill PQ-WASM verifier at http://127.0.0.1:7439"
	python3 -m http.server 7439 --bind 127.0.0.1 --directory web

agent:
	cargo run --release -p freewill-agent
