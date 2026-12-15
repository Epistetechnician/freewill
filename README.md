# Freewill

[![CI](https://github.com/Epistetechnician/freewill/actions/workflows/ci.yml/badge.svg)](https://github.com/Epistetechnician/freewill/actions/workflows/ci.yml)
[![PQ-WASM Verifier](https://img.shields.io/badge/PQ--WASM_Verifier-Live-38d39f)](https://epistetechnician.github.io/freewill/)

Privacy-preserving, IFC-gated voice & screen computer-use agent (macOS SwiftUI shell + cross-platform Rust client for macOS/Linux/Windows) built by combining:

- **Freefall's MIT SwiftUI macOS shell (`app/`)** — ScreenCaptureKit capture, Accessibility/CGEvent executor, push-to-talk voice, companion pill, and double-`Esc` kill switch (original Python brain omitted; original MIT license preserved in `LICENSE-FREEFALL`).
- **`freewill-bridge` (`crates/freewill-bridge/`)** — `#![forbid(unsafe_code)]` Rust bridge on `ws://127.0.0.1:7435/v1/session` that mediates every voice, screen, and OS command between `FreefallApp`, your model proxy, and `abzu-broker` (`127.0.0.1:7420`).
- **Private inference rails** — works with closed models over **`lunarproxy`** (`127.0.0.1:8790/v1`, Tor/ShadeNet + zkAPI), local open models via **Ollama** (`127.0.0.1:11434/v1`), or **Regents Cloak** (`127.0.0.1:8742/v1`, local MLX / TEE).

## Security & Privacy Controls (v0.1)

1. **Pixel-free UI grounding by default (`FREEWILL_SEND_PIXELS=0`):** Raw screenshots are stripped before LLM calls unless you opt in (`FREEWILL_SEND_PIXELS=1` or `auto` for sparse-AX apps). Instead, `freewill-bridge` summarizes Freefall's Accessibility element tree (`ax.elements`) into normalized `@(x,y)` coordinates.
2. **Reversible PII & secret redaction (`src/redact.rs`):** Before any prompt or Accessibility label leaves your Mac, API tokens (`sk-`, `ghp_`, `xoxb-`, `AKIA`, `eyJ`, `AIza`), emails, SSNs, credit cards, phone numbers, IPv4 addresses, `/Users/<name>` paths, and `$USER` are replaced with deterministic placeholders (`[EMAIL_1]`, `[HOME_1]`, ...) and restored locally on returned commands.
3. **Dual-Lattice Taint IFC (`src/policy.rs`):** Untrusted screen taint (`UntrustedScreen`) is blocked from escalating into privileged OS actions (Terminal, shell execution, credentials) under the policy rules in `src/policy.rs`, emitting a BLAKE3 receipt instead of OS input.
4. **Abzu broker journaling & interactive CIBA:** Gated actions are sent best-effort to `abzu-broker` (`POST /api/ingest`) when reachable (not enforced if the broker is offline), `GET /healthz` includes `abzu_pqai_floor`, and privileged trusted actions ask for `confirm.request` / `confirm.reply` approval (`/api/ciba/{id}/approve`) before dispatching `computer.commands`.

## Quickstart

Grant your terminal app **Screen & System Audio Recording** and **Accessibility** in **System Settings → Privacy & Security** (required by macOS TCC when launching via `swift run`).

```bash
# Run unit tests & clippy
make test && make lint

# Option A: 100% local open model via Ollama (no API key, no cloud)
make stack-ollama

# Option B: Closed model via lunarproxy over Tor (requires patched lunarproxy + OPENAI_API_KEY)
export OPENAI_API_KEY="sk-..."
make stack-tor

# Option C: Bridge + FreefallApp against an existing OpenAI-compatible proxy on :8790
FREEWILL_LLM_API_KEY="$OPENAI_API_KEY" make stack

# Option D: Cross-platform Rust client (macOS / Linux / Windows)
make agent

# Zero-trust Abzu PQ-WASM receipt verifier (also live on GitHub Pages: https://epistetechnician.github.io/freewill/)
make web
```

### Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `FREEWILL_BIND` | `127.0.0.1:7435` | Bridge listen address (loopback-only) |
| `FREEWILL_LLM_BASE_URL` | `http://127.0.0.1:8790/v1` | OpenAI-compatible proxy (`lunarproxy`, Ollama, Cloak) |
| `FREEWILL_MODEL` | `gpt-4o-mini` | Planner model name |
| `FREEWILL_SEND_PIXELS` | `0` | `0` = AX-tree only, `auto` = fallback when AX empty, `1` = attach JPEG |
| `ABZU_BROKER_URL` | `http://127.0.0.1:7420` | Abzu broker URL for journaling, CIBA, and PQAI health |

## Current Limits (v0.1)

- `RedactionMap` uses deterministic pattern matching (tokens, emails, SSNs, cards, phones, IPv4s, local paths/`$USER`); arbitrary free-form personal names or prose PII require an on-device NER/SLM pass.
- `freewill-bridge` emits local BLAKE3 receipts and journals to `abzu-broker`; end-to-end quad-signed (`Ed25519` + `ML-DSA` + `FN-DSA` + `SLH-DSA`) per-action receipts from `abzu-broker` are planned for v0.2.
- Complex canvas/Electron apps with sparse Accessibility trees may require `FREEWILL_SEND_PIXELS=auto` or a local vision model.

## Patches

- `patches/lunarproxy-macos-termios.patch` — fixes `vbuterin/lunarproxy` compilation on macOS (`syscall.TCGETS`/`TCSETS` → `syscall.TIOCGETA`/`TIOCSETA`).
