# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories:

<https://github.com/Epistetechnician/freewill/security/advisories/new>

Do **not** open a public issue or pull request for security vulnerabilities.

Include a clear description of the issue, reproduction steps, affected commit/version, and impact. We aim to acknowledge reports within 3 business days and provide an initial assessment within 10 business days.

## Supported Versions

Security fixes are applied to the latest release and the default branch.

## Scope

Reports covering information-flow control (IFC) bypasses, PII redaction leaks in the Rust bridge, unsafe screen/voice tool execution, or WASM verifier integrity issues are in scope. Please note documented v0.1 boundaries in `README.md`.
