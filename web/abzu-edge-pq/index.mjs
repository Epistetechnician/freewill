/**
 * @epistetechnician/abzu-edge-pq — Zero-dependency ESM + WASM SDK for:
 *   1. Standalone Trident triple-hybrid PQ KEM (X25519 + ML-KEM-768 + HQC-192)
 *      and chain-bound BLAKE3-256 Encrypt-then-MAC AbzuHotFrame channels (zero broker needed).
 *   2. TEE-attested (GCP Confidential Space Intel TDX / Ed25519 EAT JWT) + PQ-cosigned
 *      (ML-DSA-65 + SLH-DSA-SHA2-128f) + shock-floor-enforced HTTP/WebSocket sessions.
 *   3. High-monitorability structured telemetry (OTel/JSONL-ready events + live posture snapshots).
 *
 * Works in Browsers, Cloudflare Workers, Deno, and Node 20+ using standard WebCrypto
 * (crypto.getRandomValues) and WebAssembly.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function randomBytesHex(len) {
  const buf = new Uint8Array(len);
  globalThis.crypto.getRandomValues(buf);
  const hex = Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  buf.fill(0);
  return hex;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function nowMs() {
  return typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

/**
 * Structured telemetry collector for cryptographic monitorability.
 * Emits OTel/JSONL-ready events to `onEvent` and maintains live posture counters.
 */
export function createTelemetryCollector({ onEvent = null, sessionId = null } = {}) {
  const state = {
    sessionId,
    kemSuite: null,
    tridentActive: false,
    shockFloor: null,
    attestationTier: null,
    pqPubkeyPinned: false,
    handshakesAttempted: 0,
    handshakesSucceeded: 0,
    handshakesFailed: 0,
    downgradesRejected: 0,
    framesSealed: 0,
    framesVerified: 0,
    frameErrors: 0,
    didVerifications: 0,
    shockEscalations: 0,
    bytesSealed: 0,
    bytesVerified: 0,
    lastHandshakeMs: null,
    lastFrameMs: null,
    lastError: null,
    events: [],
  };

  function emit(event, fields = {}) {
    const rec = {
      event,
      ts: new Date().toISOString(),
      sessionId: fields.sessionId ?? state.sessionId,
      ...fields,
    };
    state.events.push(rec);
    if (state.events.length > 256) state.events.shift();

    if (event === "handshake.start") state.handshakesAttempted += 1;
    if (event === "handshake.ok") {
      state.handshakesSucceeded += 1;
      state.kemSuite = fields.kemSuite ?? state.kemSuite;
      state.tridentActive = Boolean(fields.tridentActive);
      state.shockFloor = fields.shockFloor ?? state.shockFloor;
      state.attestationTier = fields.attestationTier ?? state.attestationTier;
      state.pqPubkeyPinned = Boolean(fields.pqPubkeyPinned);
      state.lastHandshakeMs = fields.durationMs ?? null;
    }
    if (event === "handshake.error") {
      state.handshakesFailed += 1;
      state.lastError = fields.error ?? null;
      if (String(fields.error ?? "").includes("trident_hqc192_required_downgrade_rejected")) {
        state.downgradesRejected += 1;
      }
    }
    if (event === "kem.downgrade_rejected") {
      state.downgradesRejected += 1;
      state.lastError = fields.error ?? null;
    }
    if (event === "frame.seal.ok") {
      state.framesSealed += 1;
      state.bytesSealed += fields.bytesOut ?? 0;
      state.lastFrameMs = fields.durationMs ?? null;
    }
    if (event === "frame.verify.ok") {
      state.framesVerified += 1;
      state.bytesVerified += fields.bytesIn ?? 0;
      state.lastFrameMs = fields.durationMs ?? null;
    }
    if (event === "frame.error") {
      state.frameErrors += 1;
      state.lastError = fields.error ?? null;
    }
    if (event === "did.verify") state.didVerifications += 1;
    if (event === "shock.escalated") {
      state.shockEscalations += 1;
      state.shockFloor = fields.tier ?? state.shockFloor;
    }

    if (typeof onEvent === "function") {
      try {
        onEvent(rec);
      } catch {
        // Never allow telemetry sink errors to break cryptographic flow.
      }
    }
    return rec;
  }

  return {
    emit,
    snapshot() {
      return {
        ...state,
        recentEventsCount: state.events.length,
        events: undefined,
      };
    },
    recentEvents() {
      return state.events.slice();
    },
  };
}

/**
 * Instantiate `abzu_wasm.wasm` from a URL, Response, ArrayBuffer/Uint8Array, or WebAssembly.Module.
 * Returns a thin JS handle over the WASM linear-memory JSON ABI.
 */
export async function loadEdgeWasm(source) {
  let instance;
  if (source instanceof WebAssembly.Instance) {
    instance = source;
  } else if (source instanceof WebAssembly.Module) {
    instance = await WebAssembly.instantiate(source, {});
  } else if (source instanceof Response) {
    const bytes = await source.arrayBuffer();
    ({ instance } = await WebAssembly.instantiate(bytes, {}));
  } else if (typeof source === "string" || source instanceof URL) {
    const res = await fetch(source);
    if (!res.ok) throw new Error(`wasm fetch failed: ${res.status}`);
    const bytes = await res.arrayBuffer();
    ({ instance } = await WebAssembly.instantiate(bytes, {}));
  } else {
    ({ instance } = await WebAssembly.instantiate(source, {}));
  }

  const { exports } = instance;
  function callJson(fnName, payload = null) {
    const fn = exports[fnName];
    if (typeof fn !== "function") {
      throw new Error(`abzu_wasm missing export: ${fnName}`);
    }
    if (payload !== null) {
      const inputBytes = textEncoder.encode(JSON.stringify(payload));
      const inPtr = exports.abzu_wasm_alloc_input(inputBytes.length);
      new Uint8Array(exports.memory.buffer, inPtr, inputBytes.length).set(inputBytes);
    }
    const outLen = fn();
    const outPtr = exports.abzu_wasm_output_ptr();
    const outBytes = new Uint8Array(exports.memory.buffer, outPtr, outLen);
    return JSON.parse(textDecoder.decode(outBytes));
  }

  return {
    instance,
    capabilities() {
      return callJson("abzu_wasm_capabilities", null);
    },
    kemKeygen(input) {
      return callJson("abzu_wasm_kem_keygen", input);
    },
    kemEncapsulate(input) {
      return callJson("abzu_wasm_kem_encapsulate", input);
    },
    kemDecapsulate(input) {
      return callJson("abzu_wasm_kem_decapsulate", input);
    },
    verifyAndEncapsulate(input) {
      return callJson("abzu_wasm_verify_and_encapsulate_edge", input);
    },
    sealHotFrame(input) {
      return callJson("abzu_wasm_seal_hot_frame", input);
    },
    verifyHotFrame(input) {
      return callJson("abzu_wasm_verify_hot_frame", input);
    },
    verifyDidChain(input) {
      return callJson("abzu_wasm_verify_did_chain", input);
    },
    sePrfDerive(input) {
      return callJson("abzu_wasm_se_prf_derive", input);
    },
    transcribeAccountSetup(input) {
      return callJson("abzu_wasm_transcribe_account_setup", input);
    },
    sealStateEnvelope(input) {
      return callJson("abzu_wasm_seal_state_envelope", input);
    },
    openStateEnvelope(input) {
      return callJson("abzu_wasm_open_state_envelope", input);
    },
    transcribeEncryptedState(input) {
      return callJson("abzu_wasm_transcribe_encrypted_state", input);
    },
    verifyTranscriptionReceipt(input) {
      return callJson("abzu_wasm_verify_transcription_receipt", input);
    },
    verifyZeroRecombStark(input) {
      return callJson("abzu_wasm_verify_zero_recomb_stark", input);
    },
    sealTridentP2Aead(input) {
      return callJson("abzu_wasm_seal_trident_p2aead", input);
    },
    openTridentP2Aead(input) {
      return callJson("abzu_wasm_open_trident_p2aead", input);
    },
    verifyTridentVctStark(input) {
      return callJson("abzu_wasm_verify_trident_vct_stark", input);
    },
    zeroRecombWotsSign(input) {
      return callJson("abzu_wasm_zero_recomb_wots_sign", input);
    },
    verifyZeroRecombReceipt(input) {
      return callJson("abzu_wasm_verify_zero_recomb_receipt", input);
    },
    trident256Keygen(input) {
      return callJson("abzu_wasm_trident256_keygen", input);
    },
    trident256Encapsulate(input) {
      return callJson("abzu_wasm_trident256_encapsulate", input);
    },
    trident256Decapsulate(input) {
      return callJson("abzu_wasm_trident256_decapsulate", input);
    },
    trident256SealAead(input) {
      return callJson("abzu_wasm_trident256_seal_aead", input);
    },
    trident256OpenAead(input) {
      return callJson("abzu_wasm_trident256_open_aead", input);
    },
    webauthnSeChallenge(input) {
      return callJson("abzu_wasm_webauthn_se_challenge", input);
    },
    inspectIntelTdxQuote(input) {
      return callJson("abzu_wasm_inspect_intel_tdx_quote", input);
    },
  };
}

/**
 * Load the Phase 3 client-side `abzu_vct_prover.wasm` (WASM SIMD128 Circle STARK prover for
 * packed `LOG_SIZE = 12` `TridentPoseidon2Aead` VCT — zero cloud plaintext exposure).
 * Works in Node 20+, Browsers, Cloudflare Workers, and Swift WasmKit with zero host imports.
 */
export async function loadAbzuVctProverWasm(wasmSource = null) {
  let bytes;
  if (wasmSource instanceof Uint8Array || wasmSource instanceof ArrayBuffer) {
    bytes = wasmSource;
  } else {
    const url = wasmSource ?? new URL("./abzu_vct_prover.wasm", import.meta.url);
    if (typeof process !== "undefined" && process.versions?.node && url instanceof URL && url.protocol === "file:") {
      const { readFile } = await import("node:fs/promises");
      bytes = await readFile(url);
    } else {
      const resp = await fetch(url);
      if (!resp.ok) throw new Error(`Failed to fetch abzu_vct_prover.wasm: ${resp.status}`);
      bytes = await resp.arrayBuffer();
    }
  }
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const exports = instance.exports;
  const memory = exports.memory;

  function callJson(fnName, payload) {
    const fn = exports[fnName];
    if (typeof fn !== "function") throw new Error(`Missing WASM export: ${fnName}`);
    const inputBytes = textEncoder.encode(JSON.stringify(payload));
    const inPtr = exports.abzu_vct_alloc(inputBytes.length);
    new Uint8Array(memory.buffer, inPtr, inputBytes.length).set(inputBytes);
    let outLen;
    try {
      outLen = fn(inPtr, inputBytes.length);
    } finally {
      exports.abzu_vct_free(inPtr, inputBytes.length);
    }
    const outPtr = exports.abzu_vct_output_ptr();
    const outBytes = new Uint8Array(memory.buffer, outPtr, outLen);
    return JSON.parse(textDecoder.decode(outBytes));
  }

  return {
    prepareClientSignRequest(input) {
      return callJson("abzu_vct_prepare_client_sign_request_json", input);
    },
    xmssSignIndependent(input) {
      return callJson("abzu_vct_xmss_sign_independent_json", input);
    },
    proveTridentVct(input) {
      const payload = {
        ...input,
        zk_entropy_seed_hex: input.zk_entropy_seed_hex ?? randomBytesHex(32),
      };
      return callJson("abzu_vct_prove_json", payload);
    },
    verifyTridentVct(input) {
      return callJson("abzu_vct_verify_json", input);
    },
  };
}

/**
 * Standalone Trident (X25519 + ML-KEM-768 + HQC-192) keypair generator — zero broker required.
 * Call `destroy()` when done to drop the seed reference.
 */
export function createTridentKeypair(wasm, { seed96Hex = null } = {}) {
  let seed = seed96Hex ?? randomBytesHex(96);
  const res = wasm.kemKeygen({ seed_96_hex: seed });
  if (!res.ok) {
    seed = "";
    throw new Error(`Trident keygen failed (${res.badge}): ${res.error}`);
  }
  return {
    publicBundle: res.public_bundle,
    publicKeyHashHex: res.public_key_hash_hex,
    kemSuite: res.kem_suite,
    tridentActive: res.trident_active,
    decapsulate(ciphertext, { transcriptContext = "abzu/trident/v1" } = {}) {
      if (!seed) throw new Error("Trident keypair has been destroyed");
      const dec = wasm.kemDecapsulate({
        seed_96_hex: seed,
        ciphertext,
        transcript_context: transcriptContext,
      });
      if (!dec.ok) {
        throw new Error(`Trident decapsulate failed (${dec.badge}): ${dec.error}`);
      }
      return {
        sharedSecretHex: dec.shared_secret_hex,
        kemSuite: dec.kem_suite,
        tridentActive: dec.trident_active,
      };
    },
    destroy() {
      seed = "";
    },
  };
}

/**
 * Standalone Trident (X25519 + ML-KEM-768 + HQC-192) encapsulation — zero broker required.
 * Enforces `requireTrident: true` by default (fail-closed against HQC-192 downgrade).
 */
export function tridentEncapsulate(
  wasm,
  peerPublicBundle,
  { transcriptContext = "abzu/trident/v1", requireTrident = true, onTelemetry = null } = {},
) {
  const telemetry = createTelemetryCollector({ onEvent: onTelemetry, sessionId: "standalone-kem" });
  const t0 = nowMs();
  const res = wasm.kemEncapsulate({
    peer: peerPublicBundle,
    transcript_context: transcriptContext,
    seed_64_hex: randomBytesHex(64),
    require_trident: requireTrident,
  });
  const durationMs = Number((nowMs() - t0).toFixed(2));
  if (!res.ok) {
    const evt =
      res.badge === "KEM-DOWNGRADE-ERR" ? "kem.downgrade_rejected" : "handshake.error";
    telemetry.emit(evt, { ok: false, badge: res.badge, error: res.error, durationMs });
    throw new Error(`Trident encapsulate failed (${res.badge}): ${res.error}`);
  }
  telemetry.emit("handshake.ok", {
    ok: true,
    badge: res.badge,
    kemSuite: res.kem_suite,
    tridentActive: res.trident_active,
    ciphertextBytes: res.ciphertext_bytes,
    durationMs,
  });
  return {
    ciphertext: res.ciphertext,
    sharedSecretHex: res.shared_secret_hex,
    kemSuite: res.kem_suite,
    tridentActive: res.trident_active,
    ciphertextBytes: res.ciphertext_bytes,
    telemetry: telemetry.snapshot(),
  };
}

/**
 * Standalone transport-agnostic encrypted AbzuHotFrame channel (zero broker required).
 * Pair two instances initialized with the same `sharedSecretHex` (e.g. from `tridentEncapsulate`)
 * over HTTP, WebSocket, WebRTC, NATS, postMessage, or A2A agent transports.
 */
export function createStandaloneEncryptedChannel(
  wasm,
  {
    sharedSecretHex,
    epochId = 1,
    floor = "LatticePq",
    initChainBindHex = "00".repeat(8),
    sessionId = "standalone-channel",
    onTelemetry = null,
  },
) {
  if (!sharedSecretHex || sharedSecretHex.length !== 64) {
    throw new Error("sharedSecretHex must be a 32-byte (64 hex chars) secret");
  }
  const telemetry = createTelemetryCollector({ onEvent: onTelemetry, sessionId });
  let txSeq = 1;
  let txChainBind = initChainBindHex;
  let rxLastSeq = 0;
  let rxChainBind = initChainBindHex;

  return {
    seal(
      payload,
      {
        taint = {
          integrity: "Trusted",
          confidentiality: "Public",
          origins: ["standalone-edge"],
          declassified_bits: 0,
        },
        effect = "Inv",
        tier = floor,
      } = {},
    ) {
      const t0 = nowMs();
      const plaintext = typeof payload === "string" ? payload : JSON.stringify(payload);
      const sealed = wasm.sealHotFrame({
        epoch_root_secret_hex: sharedSecretHex,
        tier,
        epoch_id: epochId,
        next_tx_seq: txSeq,
        prev_chain_bind_hex: txChainBind,
        taint,
        effect,
        plaintext_hex: bytesToHex(textEncoder.encode(plaintext)),
      });
      const durationMs = Number((nowMs() - t0).toFixed(2));
      if (!sealed.ok) {
        telemetry.emit("frame.error", { op: "seal", badge: sealed.badge, error: sealed.error, durationMs });
        throw new Error(`sealHotFrame failed (${sealed.badge}): ${sealed.error}`);
      }
      txSeq = sealed.report.next_tx_seq;
      txChainBind = sealed.report.next_chain_bind_hex;
      telemetry.emit("frame.seal.ok", {
        seq: txSeq - 1,
        bytesOut: sealed.report.frame_hex.length / 2,
        tier,
        durationMs,
      });
      return {
        frameHex: sealed.report.frame_hex,
        nextTxSeq: txSeq,
        nextChainBindHex: txChainBind,
      };
    },
    open(frameHex, { activeFloor = floor } = {}) {
      const t0 = nowMs();
      const opened = wasm.verifyHotFrame({
        epoch_root_secret_hex: sharedSecretHex,
        floor: activeFloor,
        expected_epoch: epochId,
        last_seq: rxLastSeq,
        prev_chain_bind_hex: rxChainBind,
        frame_hex: frameHex,
      });
      const durationMs = Number((nowMs() - t0).toFixed(2));
      if (!opened.ok) {
        telemetry.emit("frame.error", { op: "verify", badge: opened.badge, error: opened.error, durationMs });
        throw new Error(`verifyHotFrame failed (${opened.badge}): ${opened.error}`);
      }
      rxLastSeq = opened.report.next_rx_seq;
      rxChainBind = opened.report.next_chain_bind_hex;
      const text = textDecoder.decode(new Uint8Array(opened.report.frame.payload));
      telemetry.emit("frame.verify.ok", {
        seq: rxLastSeq,
        bytesIn: frameHex.length / 2,
        floor: activeFloor,
        durationMs,
      });
      return {
        report: opened.report,
        text,
      };
    },
    getTelemetrySnapshot() {
      return telemetry.snapshot();
    },
    getRecentTelemetryEvents() {
      return telemetry.recentEvents();
    },
  };
}

/**
 * Build a strict, fail-closed post-quantum `AttestedEdgePolicy` for `verifyAndEncapsulate`.
 * - Enforces Trident triple-hybrid KEM (`requireTrident: true`) by default.
 * - Requires at least one out-of-band PQ key pin (`pinnedPqPubkeyHashHex`, `pinnedSlhDsa128fPkHex`,
 *   or `pinnedMlDsa65PkHex`) unless `insecureAllowUnpinned: true` is explicitly passed for dev.
 */
export function strictPqPolicy({
  expectedCodeMeasurementHex,
  pinnedPqPubkeyHashHex = null,
  pinnedSlhDsa128fPkHex = null,
  pinnedMlDsa65PkHex = null,
  requireRealTee = false,
  requireTrident = true,
  insecureAllowUnpinned = false,
  trustedIssuer = null,
  trustedVerifierPkHex = null,
  trustedJwkNB64url = null,
  trustedJwkEB64url = null,
  expectedImageDigest = null,
  nowSecs = Math.floor(Date.now() / 1000),
  shockFloor = "LatticePq",
}) {
  const hasPin = Boolean(pinnedPqPubkeyHashHex || pinnedSlhDsa128fPkHex || pinnedMlDsa65PkHex);
  if (!hasPin && !insecureAllowUnpinned) {
    throw new Error(
      "strictPqPolicy fail-closed: provide pinnedPqPubkeyHashHex (or pinnedSlhDsa128fPkHex / pinnedMlDsa65PkHex) out-of-band, or pass insecureAllowUnpinned: true for local dev only",
    );
  }
  return {
    expected_code_measurement_hex: expectedCodeMeasurementHex,
    require_real_tee: requireRealTee,
    require_trident: requireTrident,
    trusted_issuer: trustedIssuer,
    trusted_verifier_pk_hex: trustedVerifierPkHex,
    trusted_jwk_n_b64url: trustedJwkNB64url,
    trusted_jwk_e_b64url: trustedJwkEB64url,
    expected_image_digest: expectedImageDigest,
    now_secs: nowSecs,
    require_pq_attestation: true,
    pinned_pq_pubkey_hash_hex: pinnedPqPubkeyHashHex,
    pinned_slh_dsa_128f_pk_hex: pinnedSlhDsa128fPkHex,
    pinned_ml_dsa_65_pk_hex: pinnedMlDsa65PkHex,
    shock_floor: shockFloor,
  };
}

export async function fetchAttestedPubkey(brokerBaseUrl) {
  const res = await fetch(`${brokerBaseUrl.replace(/\/$/, "")}/api/edge/pubkey`);
  if (!res.ok) throw new Error(`pubkey fetch failed: ${res.status}`);
  return res.json();
}

export async function completeHandshake(
  brokerBaseUrl,
  { sessionId, epochId = 1, ciphertext, transcriptContext, attestationDigestHex = null },
) {
  const body = {
    session_id: sessionId,
    epoch_id: epochId,
    ciphertext,
    transcript_context: transcriptContext,
  };
  if (attestationDigestHex) {
    body.attestation_digest_hex = attestationDigestHex;
  }
  const res = await fetch(`${brokerBaseUrl.replace(/\/$/, "")}/api/edge/handshake`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`handshake failed: ${res.status}`);
  return res.json();
}

/**
 * End-to-end PQ-attested edge handshake:
 * 1. Fetches `/api/edge/pubkey`
 * 2. Verifies Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128f (+ pinned PQ key hash / TEE JWT) in WASM
 * 3. Encapsulates Trident (`X25519 + ML-KEM-768 + HQC-192`) bound to the attestation digest
 * 4. Completes `/api/edge/handshake` with the broker and emits structured telemetry
 */
export async function connectAttestedEdgeSession(
  brokerBaseUrl,
  wasm,
  {
    sessionId,
    epochId = 1,
    policy,
    transcriptContext = "abzu/edge-session/v1",
    onTelemetry = null,
    telemetryCollector = null,
  },
) {
  const telemetry =
    telemetryCollector ?? createTelemetryCollector({ onEvent: onTelemetry, sessionId });
  const t0 = nowMs();
  telemetry.emit("handshake.start", { epochId, transcriptContext });

  const attested = await fetchAttestedPubkey(brokerBaseUrl);
  const enc = wasm.verifyAndEncapsulate({
    attested,
    policy,
    transcript_context: transcriptContext,
    seed_64_hex: randomBytesHex(64),
  });
  if (!enc.ok) {
    const durationMs = Number((nowMs() - t0).toFixed(2));
    telemetry.emit("handshake.error", {
      ok: false,
      badge: enc.badge,
      error: enc.error,
      kemSuite: enc.kem_suite,
      tridentActive: enc.trident_active,
      durationMs,
    });
    throw new Error(`PQ edge attestation failed (${enc.badge}): ${enc.error}`);
  }
  const handshake = await completeHandshake(brokerBaseUrl, {
    sessionId,
    epochId,
    ciphertext: enc.ciphertext,
    transcriptContext,
    attestationDigestHex: enc.attestation_digest_hex,
  });
  const durationMs = Number((nowMs() - t0).toFixed(2));
  telemetry.emit("handshake.ok", {
    ok: true,
    badge: enc.badge,
    kemSuite: enc.kem_suite ?? "X25519MLKEM768",
    tridentActive: Boolean(enc.trident_active),
    shockFloor: handshake.floor ?? policy.shock_floor,
    attestationTier: enc.telemetry?.attestation_tier ?? null,
    pqPubkeyPinned: Boolean(enc.telemetry?.pq_pubkey_pinned),
    ciphertextBytes: enc.telemetry?.ciphertext_bytes ?? null,
    durationMs,
  });

  return {
    attested,
    handshake,
    sharedSecretHex: enc.shared_secret_hex,
    attestationDigestHex: enc.attestation_digest_hex,
    kemSuite: enc.kem_suite ?? "X25519MLKEM768",
    tridentActive: Boolean(enc.trident_active),
    handshakeTelemetry: enc.telemetry ?? null,
    getTelemetrySnapshot: () => telemetry.snapshot(),
    getRecentTelemetryEvents: () => telemetry.recentEvents(),
  };
}

export async function exchangeEncryptedFrame(brokerBaseUrl, { sessionId, frameHex }) {
  const res = await fetch(`${brokerBaseUrl.replace(/\/$/, "")}/api/edge/frame`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ session_id: sessionId, frame_hex: frameHex }),
  });
  if (!res.ok) {
    const err = new Error(`frame exchange failed: ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

export async function declarePqaiShock(brokerBaseUrl, { tier, reason }) {
  const res = await fetch(`${brokerBaseUrl.replace(/\/$/, "")}/api/pqai/shock`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ tier, reason }),
  });
  if (!res.ok) throw new Error(`shock escalation failed: ${res.status}`);
  return res.json();
}

/**
 * High-level drop-in client wrapping PQ-attested handshake + stateful bidirectional
 * encrypted AbzuHotFrame send/receive (both sealing and reply decryption run in WASM)
 * with live monitorability telemetry.
 */
export async function createAttestedEdgeClient(brokerBaseUrl, wasm, opts) {
  const telemetry = createTelemetryCollector({
    onEvent: opts.onTelemetry ?? null,
    sessionId: opts.sessionId,
  });
  const session = await connectAttestedEdgeSession(brokerBaseUrl, wasm, {
    ...opts,
    telemetryCollector: telemetry,
  });
  const epochId = opts.epochId ?? 1;
  let txSeq = 1;
  let txChainBind = session.handshake.init_chain_bind_hex;
  let rxLastSeq = 0;
  let rxChainBind = session.handshake.init_chain_bind_hex;
  const floor = session.handshake.floor;

  return {
    ...session,
    async sendEncrypted(
      payload,
      {
        taint = {
          integrity: "Trusted",
          confidentiality: "Public",
          origins: ["edge-client"],
          declassified_bits: 0,
        },
        effect = "Inv",
        tier = floor,
      } = {},
    ) {
      const t0 = nowMs();
      const plaintext = typeof payload === "string" ? payload : JSON.stringify(payload);
      const sealed = wasm.sealHotFrame({
        epoch_root_secret_hex: session.sharedSecretHex,
        tier,
        epoch_id: epochId,
        next_tx_seq: txSeq,
        prev_chain_bind_hex: txChainBind,
        taint,
        effect,
        plaintext_hex: bytesToHex(textEncoder.encode(plaintext)),
      });
      if (!sealed.ok) {
        telemetry.emit("frame.error", { op: "seal", badge: sealed.badge, error: sealed.error });
        throw new Error(`sealHotFrame failed (${sealed.badge}): ${sealed.error}`);
      }
      telemetry.emit("frame.seal.ok", {
        seq: txSeq,
        bytesOut: sealed.report.frame_hex.length / 2,
        tier,
        durationMs: Number((nowMs() - t0).toFixed(2)),
      });

      const resp = await exchangeEncryptedFrame(brokerBaseUrl, {
        sessionId: opts.sessionId,
        frameHex: sealed.report.frame_hex,
      });
      txSeq = sealed.report.next_tx_seq;
      txChainBind = sealed.report.next_chain_bind_hex;

      const t1 = nowMs();
      const reply = wasm.verifyHotFrame({
        epoch_root_secret_hex: session.sharedSecretHex,
        floor,
        expected_epoch: epochId,
        last_seq: rxLastSeq,
        prev_chain_bind_hex: rxChainBind,
        frame_hex: resp.reply_frame_hex,
      });
      if (!reply.ok) {
        telemetry.emit("frame.error", { op: "verify", badge: reply.badge, error: reply.error });
        throw new Error(`reply verifyHotFrame failed (${reply.badge}): ${reply.error}`);
      }
      rxLastSeq = reply.report.next_rx_seq;
      rxChainBind = reply.report.next_chain_bind_hex;
      telemetry.emit("frame.verify.ok", {
        seq: rxLastSeq,
        bytesIn: resp.reply_frame_hex.length / 2,
        floor,
        durationMs: Number((nowMs() - t1).toFixed(2)),
      });

      const payloadBytes = new Uint8Array(reply.report.frame.payload);
      return {
        resp,
        replyReport: reply.report,
        replyText: textDecoder.decode(payloadBytes),
      };
    },
  };
}

export function openEncryptedStream(brokerBaseUrl, sessionId) {
  const wsUrl = brokerBaseUrl.replace(/^http/, "ws").replace(/\/$/, "");
  return new WebSocket(`${wsUrl}/api/edge/ws/${encodeURIComponent(sessionId)}`);
}

/**
 * Stateful PQ-attested WebSocket stream (`/api/edge/ws/{session_id}`):
 * seals outbound AbzuHotFrames and decrypts/verifies inbound replies in WASM.
 */
export async function createEncryptedStream(brokerBaseUrl, wasm, opts) {
  const telemetry = createTelemetryCollector({
    onEvent: opts.onTelemetry ?? null,
    sessionId: opts.sessionId,
  });
  const session = await connectAttestedEdgeSession(brokerBaseUrl, wasm, {
    ...opts,
    telemetryCollector: telemetry,
  });
  const epochId = opts.epochId ?? 1;
  let txSeq = 1;
  let txChainBind = session.handshake.init_chain_bind_hex;
  let rxLastSeq = 0;
  let rxChainBind = session.handshake.init_chain_bind_hex;
  const floor = session.handshake.floor;

  const ws = openEncryptedStream(brokerBaseUrl, opts.sessionId);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", () => resolve(), { once: true });
    ws.addEventListener("error", (e) => reject(new Error(`WebSocket connect failed: ${e.message ?? e}`)), {
      once: true,
    });
  });

  return {
    ...session,
    ws,
    async sendEncrypted(
      payload,
      {
        taint = {
          integrity: "Trusted",
          confidentiality: "Public",
          origins: ["edge-ws-client"],
          declassified_bits: 0,
        },
        effect = "Inv",
        tier = floor,
      } = {},
    ) {
      const t0 = nowMs();
      const plaintext = typeof payload === "string" ? payload : JSON.stringify(payload);
      const sealed = wasm.sealHotFrame({
        epoch_root_secret_hex: session.sharedSecretHex,
        tier,
        epoch_id: epochId,
        next_tx_seq: txSeq,
        prev_chain_bind_hex: txChainBind,
        taint,
        effect,
        plaintext_hex: bytesToHex(textEncoder.encode(plaintext)),
      });
      if (!sealed.ok) {
        telemetry.emit("frame.error", { op: "seal", badge: sealed.badge, error: sealed.error });
        throw new Error(`sealHotFrame failed (${sealed.badge}): ${sealed.error}`);
      }
      telemetry.emit("frame.seal.ok", {
        seq: txSeq,
        bytesOut: sealed.report.frame_hex.length / 2,
        tier,
        durationMs: Number((nowMs() - t0).toFixed(2)),
      });

      const rawReply = await new Promise((resolve, reject) => {
        const onMsg = (ev) => {
          cleanup();
          resolve(typeof ev.data === "string" ? ev.data : textDecoder.decode(ev.data));
        };
        const onErr = (ev) => {
          cleanup();
          reject(new Error(`WebSocket error: ${ev.message ?? ev}`));
        };
        const onClose = () => {
          cleanup();
          reject(new Error("WebSocket closed before reply"));
        };
        const cleanup = () => {
          ws.removeEventListener("message", onMsg);
          ws.removeEventListener("error", onErr);
          ws.removeEventListener("close", onClose);
        };
        ws.addEventListener("message", onMsg);
        ws.addEventListener("error", onErr);
        ws.addEventListener("close", onClose);
        ws.send(sealed.report.frame_hex);
      });
      const resp = JSON.parse(rawReply);
      if (!resp.ok) {
        telemetry.emit("frame.error", { op: "ws_recv", error: resp.error });
        throw new Error(`ws frame exchange failed: ${resp.error}`);
      }
      txSeq = sealed.report.next_tx_seq;
      txChainBind = sealed.report.next_chain_bind_hex;

      const t1 = nowMs();
      const reply = wasm.verifyHotFrame({
        epoch_root_secret_hex: session.sharedSecretHex,
        floor,
        expected_epoch: epochId,
        last_seq: rxLastSeq,
        prev_chain_bind_hex: rxChainBind,
        frame_hex: resp.reply_frame_hex,
      });
      if (!reply.ok) {
        telemetry.emit("frame.error", { op: "verify", badge: reply.badge, error: reply.error });
        throw new Error(`ws reply verifyHotFrame failed (${reply.badge}): ${reply.error}`);
      }
      rxLastSeq = reply.report.next_rx_seq;
      rxChainBind = reply.report.next_chain_bind_hex;
      telemetry.emit("frame.verify.ok", {
        seq: rxLastSeq,
        bytesIn: resp.reply_frame_hex.length / 2,
        floor,
        durationMs: Number((nowMs() - t1).toFixed(2)),
      });
      return {
        resp,
        replyReport: reply.report,
        replyText: textDecoder.decode(new Uint8Array(reply.report.frame.payload)),
      };
    },
    close() {
      ws.close();
    },
  };
}

function decodeBase64UrlJson(segment) {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  const raw =
    typeof Buffer !== "undefined"
      ? Buffer.from(normalized + pad, "base64").toString("utf8")
      : textDecoder.decode(Uint8Array.from(atob(normalized + pad), (c) => c.charCodeAt(0)));
  return JSON.parse(raw);
}

/**
 * Resolve the matching RS256 JWK from Google Confidential Space's live OIDC discovery endpoint
 * for an `attestation_jwt` returned by `GET /api/edge/pubkey`.
 */
export async function fetchGoogleConfidentialSpaceJwk(
  attestationJwt,
  issuer = "https://confidentialcomputing.googleapis.com",
) {
  if (!attestationJwt || typeof attestationJwt !== "string") {
    throw new Error("missing attestation_jwt");
  }
  const [hdrB64, payB64] = attestationJwt.split(".");
  if (!hdrB64 || !payB64) throw new Error("malformed attestation_jwt");
  const header = decodeBase64UrlJson(hdrB64);
  const claims = decodeBase64UrlJson(payB64);
  const discRes = await fetch(`${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`);
  if (!discRes.ok) throw new Error(`OIDC discovery failed: ${discRes.status}`);
  const disc = await discRes.json();
  const jwksRes = await fetch(disc.jwks_uri);
  if (!jwksRes.ok) throw new Error(`JWKS fetch failed: ${jwksRes.status}`);
  const jwks = await jwksRes.json();
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error(`JWK kid ${header.kid} not found at ${disc.jwks_uri}`);
  return { jwk, header, claims };
}

/**
 * Build a strict GCP Confidential Space Intel TDX + Trident PQ policy directly from a live
 * `/api/edge/pubkey` bundle and Google's live OIDC JWKS.
 */
export async function strictTdxPolicy(
  attestedPubkey,
  {
    expectedImageDigest,
    pinnedPqPubkeyHashHex = null,
    insecureAllowUnpinned = false,
    requireTrident = true,
    trustedIssuer = "https://confidentialcomputing.googleapis.com",
    shockFloor = "LatticePq",
    nowSecs = Math.floor(Date.now() / 1000),
  },
) {
  const resolvedPin =
    pinnedPqPubkeyHashHex ?? (insecureAllowUnpinned ? attestedPubkey.pq_pubkey_hash_hex : null);
  const { jwk, header, claims } = await fetchGoogleConfidentialSpaceJwk(
    attestedPubkey.attestation_jwt,
    trustedIssuer,
  );
  return {
    policy: strictPqPolicy({
      expectedCodeMeasurementHex: attestedPubkey.code_measurement_hex,
      pinnedPqPubkeyHashHex: resolvedPin,
      requireRealTee: true,
      requireTrident,
      insecureAllowUnpinned,
      trustedIssuer,
      trustedJwkNB64url: jwk.n,
      trustedJwkEB64url: jwk.e,
      expectedImageDigest,
      nowSecs,
      shockFloor,
    }),
    jwk,
    header,
    claims,
  };
}

// ---------------------------------------------------------------------------
// Proof-Carrying Edge PQ Encrypted-State Transcriber (`abzu-transcribe`)
// ---------------------------------------------------------------------------

/**
 * Build deterministic 1,088-byte FIPS 203 ML-KEM-768 implicit-rejection ciphertexts bound to
 * `(accountDomain, actionDigestHex, slotId, nonceHex)`.
 *
 * - On iOS 26 Secure Enclave: omit `mlKemDHex`/`mlKemZHex` and feed `ctRootHex` / `ctMsgHex`
 *   into `CryptoKit.MLKEM768.PrivateKey.decapsulate(ct)`.
 * - In standalone edge/WASM mode: supply `mlKemDHex` & `mlKemZHex` to derive the shares in WASM.
 */
export function deriveSeImplicitRejectionPrf(
  wasm,
  {
    accountDomain,
    keyEpoch = 1,
    actionDigestHex,
    slotId,
    nonceHex = randomBytesHex(16),
    mlKemDHex = null,
    mlKemZHex = null,
    runSelftest = false,
  },
) {
  const res = wasm.sePrfDerive({
    account_domain: accountDomain,
    key_epoch: keyEpoch,
    action_digest_hex: actionDigestHex,
    slot_id: slotId,
    nonce_hex: nonceHex,
    ml_kem_d_hex: mlKemDHex,
    ml_kem_z_hex: mlKemZHex,
    run_selftest: runSelftest,
  });
  if (!res.ok) {
    throw new Error(`sePrfDerive failed (${res.badge}): ${res.error}`);
  }
  return {
    ctRootHex: res.ct_root_hex,
    ctMsgHex: res.ct_msg_hex,
    ctMsgDigestHex: res.ct_msg_digest_hex,
    seRootShareHex: res.se_root_share_hex,
    seMsgShareHex: res.se_msg_share_hex,
    nonceHex,
    selftestPassed: Boolean(res.selftest_passed),
  };
}

/**
 * Derive the pinned 32-byte FIPS 205 `SLH-DSA-SHA2-128f` 2-of-2 split-custody account public key
 * (`seRootShare ^ teeRootShare`) and optional hardware `ML-DSA-65` public key.
 */
export function setupSplitCustodyAccount(
  wasm,
  { accountDomain, seRootShareHex, teeRootShareHex, mlDsaSeedHex = null },
) {
  const res = wasm.transcribeAccountSetup({
    account_domain: accountDomain,
    se_root_share_hex: seRootShareHex,
    tee_root_share_hex: teeRootShareHex,
    ml_dsa_seed_hex: mlDsaSeedHex,
  });
  if (!res.ok) {
    throw new Error(`transcribeAccountSetup failed (${res.badge}): ${res.error}`);
  }
  return {
    slhDsa128fPkHex: res.slh_dsa_128f_pk_hex,
    mlDsa65PkHex: res.ml_dsa_65_pk_hex ?? null,
  };
}

/**
 * Seal a private state payload into a `trident_aead`, `info_theoretic_otp`, or
 * `public_zk_commitment` envelope inside WASM.
 */
export function sealEncryptedStateEnvelope(
  wasm,
  {
    targetKind = "trident_aead",
    domainId,
    payload,
    sharedSecretHex = null,
    kemSuite = "Trident-X25519-MLKEM768-HQC192",
    nonceHex = randomBytesHex(16),
    otpPool = null,
  },
) {
  const rawBytes =
    payload instanceof Uint8Array
      ? payload
      : textEncoder.encode(typeof payload === "string" ? payload : JSON.stringify(payload));
  const res = wasm.sealStateEnvelope({
    target_kind: targetKind,
    domain_id: domainId,
    plaintext_hex: bytesToHex(rawBytes),
    shared_secret_hex: sharedSecretHex,
    kem_suite: kemSuite,
    nonce_hex: nonceHex,
    otp_pool: otpPool,
  });
  if (!res.ok) {
    throw new Error(`sealStateEnvelope failed (${res.badge}): ${res.error}`);
  }
  return {
    envelope: res.envelope,
    stateRootHex: res.state_root_hex,
    nonceHex,
  };
}

/**
 * Authenticate and decrypt a `trident_aead` or `info_theoretic_otp` state envelope inside WASM.
 */
export function openEncryptedStateEnvelope(
  wasm,
  { envelope, sharedSecretHex = null, otpPool = null },
) {
  const res = wasm.openStateEnvelope({
    envelope,
    shared_secret_hex: sharedSecretHex,
    otp_pool: otpPool,
  });
  if (!res.ok) {
    throw new Error(`openStateEnvelope failed (${res.badge}): ${res.error}`);
  }
  const hex = res.plaintext_hex;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return {
    plaintextHex: hex,
    bytes,
    text: textDecoder.decode(bytes),
  };
}

/**
 * Execute a fail-closed, Dual-Lattice + ShockFloor-governed PQ transcription across private
 * encrypted states inside WASM, returning the sealed target envelope and offline-verifiable
 * `SLH-DSA-SHA2-128f` (+ optional `ML-DSA-65`) receipt.
 */
export function transcribeEncryptedState(wasm, input, { onTelemetry = null } = {}) {
  const telemetry = createTelemetryCollector({
    onEvent: onTelemetry,
    sessionId: input.account_domain ?? "edge-transcriber",
  });
  const t0 = nowMs();
  const res = wasm.transcribeEncryptedState(input);
  const durationMs = Number((nowMs() - t0).toFixed(2));
  if (!res.ok) {
    telemetry.emit("transcribe.error", {
      ok: false,
      badge: res.badge,
      error: res.error,
      durationMs,
    });
    const err = new Error(`transcribeEncryptedState failed (${res.badge}): ${res.error}`);
    err.badge = res.badge;
    err.wasmError = res.error;
    throw err;
  }
  telemetry.emit("transcribe.ok", {
    ok: true,
    badge: res.badge,
    tier: res.output.receipt.assumption_tier,
    targetKind: res.output.receipt.target_kind,
    nullifierHex: res.output.receipt.nullifier_hex,
    durationMs,
  });
  return {
    badge: res.badge,
    targetEnvelope: res.output.target_envelope,
    receipt: res.output.receipt,
    sePrfCtDigestHex: res.output.se_prf_ct_digest_hex,
    seenNullifiers: res.seen_nullifiers,
    durationMs,
  };
}

/**
 * Offline verify a `TranscriptionReceipt` in WASM against pinned `SLH-DSA-SHA2-128f` (+ optional
 * `ML-DSA-65`) keys, active `shockFloor`, optional `expectedTargetEnvelope`, and optional
 * `expectedStarkProofDigestHex`.
 */
export function verifyTranscriptionReceipt(
  wasm,
  {
    receipt,
    shockFloor = "LatticePq",
    pinnedSlhDsa128fPkHex,
    pinnedMlDsa65PkHex = null,
    expectedTargetEnvelope = null,
    expectedStarkProofDigestHex = null,
  },
) {
  const res = wasm.verifyTranscriptionReceipt({
    receipt,
    shock_floor: shockFloor,
    pinned_slh_dsa_128f_pk_hex: pinnedSlhDsa128fPkHex,
    pinned_ml_dsa_65_pk_hex: pinnedMlDsa65PkHex,
    expected_target_envelope: expectedTargetEnvelope,
    expected_stark_proof_digest_hex: expectedStarkProofDigestHex,
  });
  if (!res.ok) {
    const err = new Error(`verifyTranscriptionReceipt failed (${res.badge}): ${res.error}`);
    err.badge = res.badge;
    err.wasmError = res.error;
    throw err;
  }
  return res.report;
}
