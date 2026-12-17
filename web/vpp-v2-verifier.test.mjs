import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { loadEdgeWasm, randomBytesHex } from "./abzu-edge-pq/index.mjs";
import {
  SAMPLE_VPP_V2_RECEIPT,
  computeVppMultiMetricDigests,
  verifyVppMultiMetricReceipt,
} from "./vpp-v2-verifier.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const clone = (obj) => structuredClone(obj);

async function rehash(receipt) {
  const { axis_digests, canonical_sha256 } = await computeVppMultiMetricDigests(receipt);
  return { ...receipt, axis_digests, canonical_sha256 };
}

test("SAMPLE_VPP_V2_RECEIPT verifies via WebCrypto SHA-256 and matches Python canonical digest", async () => {
  const res = await verifyVppMultiMetricReceipt(SAMPLE_VPP_V2_RECEIPT, {
    requireHashPqaiFloor: true,
  });
  assert.equal(res.ok, true, `Expected valid receipt, got errors: ${res.errors.join("; ")}`);
  assert.equal(
    res.computedCanonicalSha256,
    "4834d01a6837c2916c1787d59b6891292fba8b9588dd29a039560611dc7ea40c",
  );
  assert.equal(res.canonicalMatch, true);
  assert.equal(res.axes.length, 4);
  assert.ok(res.axes.every((a) => a.ok));
});

test("1-byte tamper on each of Axes 1-4 fails canonical and axis digest checks", async () => {
  const flip = (h) => (h[0] === "0" ? "1" : "0") + h.slice(1);

  const t1 = clone(SAMPLE_VPP_V2_RECEIPT);
  t1.axis1_pretraining_loss.bits_per_byte_micro += 1;
  const r1 = await verifyVppMultiMetricReceipt(t1);
  assert.equal(r1.ok, false);
  assert.equal(r1.axes[0].digestOk, false);
  assert.equal(r1.canonicalMatch, false);

  const t2 = clone(SAMPLE_VPP_V2_RECEIPT);
  t2.axis2_rl_capability.manifest_sha256 = flip(t2.axis2_rl_capability.manifest_sha256);
  const r2 = await verifyVppMultiMetricReceipt(t2);
  assert.equal(r2.ok, false);
  assert.equal(r2.axes[1].digestOk, false);
  assert.equal(r2.canonicalMatch, false);

  const t3 = clone(SAMPLE_VPP_V2_RECEIPT);
  t3.axis3_monitorability.auditor_bundle_sha256 = flip(t3.axis3_monitorability.auditor_bundle_sha256);
  const r3 = await verifyVppMultiMetricReceipt(t3);
  assert.equal(r3.ok, false);
  assert.equal(r3.axes[2].digestOk, false);
  assert.equal(r3.canonicalMatch, false);

  const t4 = clone(SAMPLE_VPP_V2_RECEIPT);
  t4.axis4_pq_custody_floor.source_pq_bundle_sha256 = flip(t4.axis4_pq_custody_floor.source_pq_bundle_sha256);
  const r4 = await verifyVppMultiMetricReceipt(t4);
  assert.equal(r4.ok, false);
  assert.equal(r4.axes[3].digestOk, false);
  assert.equal(r4.canonicalMatch, false);
});

test("T0_CLASSICAL downgrade rejected fail-closed even with recomputed SHA-256", async () => {
  const bad = clone(SAMPLE_VPP_V2_RECEIPT);
  bad.axis4_pq_custody_floor.custody_tier = "T0_CLASSICAL";
  bad.axis4_pq_custody_floor.minimum_pq_tier = "T0_CLASSICAL";
  bad.axis4_pq_custody_floor.allowed_tiers = ["T0_CLASSICAL"];
  bad.axis4_pq_custody_floor.reject_t0_classical = false;
  bad.axis4_pq_custody_floor.classical_ed25519_sufficient = true;
  const forged = await rehash(bad);

  const res = await verifyVppMultiMetricReceipt(forged);
  assert.equal(res.ok, false);
  assert.equal(res.canonicalMatch, true);
  assert.equal(res.axes[3].ok, false);
  assert.match(res.axes[3].error, /classical downgrade rejected fail-closed/);
});

test("HashPqai rank-2 floor rejects T1_HYBRID_ED25519_MLDSA65 when strict floor enabled", async () => {
  const lat = clone(SAMPLE_VPP_V2_RECEIPT);
  lat.axis4_pq_custody_floor.custody_tier = "T1_HYBRID_ED25519_MLDSA65";
  lat.axis4_pq_custody_floor.pq_algorithms_verified = ["ML-DSA-65"];
  const forged = await rehash(lat);

  const okT1 = await verifyVppMultiMetricReceipt(forged, { requireHashPqaiFloor: false });
  assert.equal(okT1.ok, true);

  const failT2 = await verifyVppMultiMetricReceipt(forged, { requireHashPqaiFloor: true });
  assert.equal(failT2.ok, false);
  assert.match(failT2.axes[3].error, /HashPqai hash-only floor required/);
});

test("Lean 4 sorry injection and InterpAudit TPR/FPR breach rejected fail-closed", async () => {
  const sorryRec = clone(SAMPLE_VPP_V2_RECEIPT);
  sorryRec.axis2_rl_capability.sorry_count = 1;
  const rSorry = await verifyVppMultiMetricReceipt(await rehash(sorryRec));
  assert.equal(rSorry.ok, false);
  assert.match(rSorry.axes[1].error, /sorry injection rejected/);

  const tprBreach = clone(SAMPLE_VPP_V2_RECEIPT);
  tprBreach.axis3_monitorability.heldout_flaws_caught = 6;
  tprBreach.axis3_monitorability.heldout_tpr_ppm = 500_000;
  const rTpr = await verifyVppMultiMetricReceipt(await rehash(tprBreach));
  assert.equal(rTpr.ok, false);
  assert.match(rTpr.axes[2].error, /TPR gate breach/);

  const fprBreach = clone(SAMPLE_VPP_V2_RECEIPT);
  fprBreach.axis3_monitorability.heldout_false_positives = 1;
  fprBreach.axis3_monitorability.heldout_fpr_ppm = 500_000;
  const rFpr = await verifyVppMultiMetricReceipt(await rehash(fprBreach));
  assert.equal(rFpr.ok, false);
  assert.match(rFpr.axes[2].error, /FPR gate breach/);
});

test("abzu_wasm.wasm binds verified VPP v2 digest under HashPqai floor without breaking IFC", async () => {
  const wasmBytes = fs.readFileSync(path.join(__dirname, "abzu-edge-pq", "abzu_wasm.wasm"));
  const wasm = await loadEdgeWasm(wasmBytes);
  const secret = randomBytesHex(32);

  const res = await verifyVppMultiMetricReceipt(SAMPLE_VPP_V2_RECEIPT, {
    requireHashPqaiFloor: true,
  });
  assert.equal(res.ok, true);

  const sealed = wasm.sealHotFrame({
    epoch_root_secret_hex: secret,
    tier: "HashPqai",
    epoch_id: 1,
    next_tx_seq: 1,
    prev_chain_bind_hex: "00".repeat(8),
    taint: {
      integrity: "Trusted",
      confidentiality: "Internal",
      origins: ["vpp.multi_metric.v1"],
      declassified_bits: 0,
    },
    effect: "Pure",
    plaintext_hex: res.computedCanonicalSha256,
  });
  assert.equal(sealed.ok, true);

  const verified = wasm.verifyHotFrame({
    epoch_root_secret_hex: secret,
    floor: "HashPqai",
    expected_epoch: 1,
    last_seq: 0,
    prev_chain_bind_hex: "00".repeat(8),
    frame_hex: sealed.report.frame_hex,
    max_integrity: "Declassified",
    sink_confidentiality: "Internal",
  });
  assert.equal(verified.ok, true);
  assert.equal(verified.badge, "WASMV-OK");
});
