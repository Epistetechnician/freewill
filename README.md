# Freewill

Verifiable, privacy-preserving macOS voice & screen agent combining:
- **Freefall's MIT SwiftUI shell (`app/`)** — ScreenCaptureKit capture, Accessibility/CGEvent executor, push-to-talk & companion cursor (Python brain removed).
- **`freewill-bridge` (`crates/freewill-bridge/`)** — `#![forbid(unsafe_code)]` Rust bridge enforcing Dual-Lattice Taint IFC (`UntrustedScreen` cannot escalate to privileged OS actions), Discrete-Action Barrier rules, and BLAKE3 action receipts, wired to **`abzu-broker`** (`127.0.0.1:7420`).
- **Private inference rails** — routes closed & open models through **`lunarproxy`** (`127.0.0.1:8790/v1`, Tor/ShadeNet + zkAPI) or **Regents Cloak** (`127.0.0.1:8742/v1`, local MLX vision + secret redaction + TEE).

## Quickstart

```bash
# 1. Build & test the Rust bridge
make test

# 2. Run freewill-bridge (defaults: lunarproxy on :8790, abzu-broker on :7420)
make run
```

## Patches

- `patches/lunarproxy-macos-termios.patch` — fixes `vbuterin/lunarproxy` compilation on macOS (`syscall.TCGETS`/`TCSETS` → `syscall.TIOCGETA`/`TIOCSETA`).
