#![forbid(unsafe_code)]

//! Verifiable Perplexity Protocol (VPP) closed-API audit engine for `freewill-bridge`.
//!
//! Combines:
//! 1. Censored top-K tail lower bound:
//!    `NLL_true >= -ln(min(q_(K), 1 - sum_{j<=K} q_(j)))` when the emitted token is censored,
//!    or `-logprob` when present in the returned top-K distribution.
//! 2. Anytime-valid Ville/Hoeffding supermartingale (e-process) detecting silent quantization
//!    or model bait-and-switch without TEEs or open weights (`e_value >= 20.0` => alpha = 0.05 alert).
//! 3. BLAKE3 Merkle Sum Tree committing per-turn `(token_count, sum_nll_lb)` leaves.

use serde::Serialize;

const MIN_TAIL_PROB: f64 = 1e-12;
const NLL_CLIP_MIN: f64 = 0.0;
const NLL_CLIP_MAX: f64 = 12.0;
const DEFAULT_BASELINE_NLL: f64 = 1.8;
const DEFAULT_LAMBDA: f64 = 0.15;
const ALERT_THRESHOLD: f64 = 20.0; // alpha = 0.05 anytime-valid Ville bound

#[derive(Debug, Clone)]
struct SumLeaf {
    token_count: u64,
    sum_nll_lb: f64,
    hash: [u8; 32],
}

#[derive(Debug, Clone, Serialize)]
pub struct VppSnapshot {
    pub turns_audited: u64,
    pub tokens_audited: u64,
    pub censored_tokens: u64,
    pub mean_nll_lb: f64,
    pub baseline_nll: f64,
    pub e_value: f64,
    pub alert_threshold: f64,
    pub status: &'static str,
    pub merkle_sum_root: String,
}

#[derive(Debug)]
pub struct VppAuditor {
    baseline_nll: f64,
    lambda: f64,
    log_e_value: f64,
    tokens_audited: u64,
    censored_tokens: u64,
    total_nll_lb: f64,
    leaves: Vec<SumLeaf>,
}

impl Default for VppAuditor {
    fn default() -> Self {
        Self::new(DEFAULT_BASELINE_NLL, DEFAULT_LAMBDA)
    }
}

impl VppAuditor {
    #[must_use]
    pub fn new(baseline_nll: f64, lambda: f64) -> Self {
        Self {
            baseline_nll,
            lambda,
            log_e_value: 0.0,
            tokens_audited: 0,
            censored_tokens: 0,
            total_nll_lb: 0.0,
            leaves: Vec::new(),
        }
    }

    /// Compute the exact censored top-K tail NLL lower bound for a single token.
    #[must_use]
    pub fn censored_top_k_nll_lb(
        observed_logprob: Option<f64>,
        top_k_logprobs: &[f64],
    ) -> (f64, bool) {
        if let Some(lp) = observed_logprob {
            if lp.is_finite() && lp <= 0.0 {
                return ((-lp).clamp(NLL_CLIP_MIN, NLL_CLIP_MAX), false);
            }
        }
        if top_k_logprobs.is_empty() {
            return (0.0, true);
        }
        let mut sum_q = 0.0_f64;
        let mut min_q = f64::INFINITY;
        for &lp in top_k_logprobs {
            if lp.is_finite() && lp <= 0.0 {
                let q = lp.exp();
                sum_q += q;
                if q < min_q {
                    min_q = q;
                }
            }
        }
        if !min_q.is_finite() {
            return (0.0, true);
        }
        let residual = (1.0 - sum_q).max(MIN_TAIL_PROB);
        let tail_ub = min_q.min(residual).max(MIN_TAIL_PROB);
        let nll_lb = (-tail_ub.ln()).clamp(NLL_CLIP_MIN, NLL_CLIP_MAX);
        (nll_lb, true)
    }

    /// Ingest an OpenAI-compatible `choices[0].logprobs.content` JSON array.
    pub fn ingest_openai_logprobs(&mut self, content_arr: &[serde_json::Value]) -> Option<VppSnapshot> {
        if content_arr.is_empty() {
            return None;
        }
        let mut turn_tokens = 0u64;
        let mut turn_sum_nll = 0.0f64;
        let range = NLL_CLIP_MAX - NLL_CLIP_MIN;
        let hoeffding_penalty = (self.lambda * self.lambda * range * range) / 8.0;

        for item in content_arr {
            let token_str = item.get("token").and_then(serde_json::Value::as_str);
            let top_arr = item
                .get("top_logprobs")
                .and_then(serde_json::Value::as_array);

            let mut top_lps = Vec::new();
            let mut matched_lp = None;
            if let Some(arr) = top_arr {
                for entry in arr {
                    if let Some(lp) = entry.get("logprob").and_then(serde_json::Value::as_f64) {
                        top_lps.push(lp);
                        if matched_lp.is_none()
                            && token_str.is_some()
                            && entry.get("token").and_then(serde_json::Value::as_str) == token_str
                        {
                            matched_lp = Some(lp);
                        }
                    }
                }
            }
            if matched_lp.is_none() {
                // Only use item.logprob if top_logprobs wasn't supplied; when top_logprobs IS
                // supplied and the token is absent, treat it as censored and use the tail bound.
                if top_lps.is_empty() {
                    matched_lp = item.get("logprob").and_then(serde_json::Value::as_f64);
                }
            }

            let (nll_lb, censored) = Self::censored_top_k_nll_lb(matched_lp, &top_lps);
            self.tokens_audited += 1;
            if censored {
                self.censored_tokens += 1;
            }
            self.total_nll_lb += nll_lb;
            turn_tokens += 1;
            turn_sum_nll += nll_lb;

            // Ville / Hoeffding anytime-valid supermartingale update.
            let delta = self.lambda * (nll_lb - self.baseline_nll) - hoeffding_penalty;
            self.log_e_value = (self.log_e_value + delta).clamp(-50.0, 50.0);
        }

        if turn_tokens > 0 {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"freewill:vpp:leaf:v1:");
            hasher.update(&(self.leaves.len() as u64).to_le_bytes());
            hasher.update(&turn_tokens.to_le_bytes());
            hasher.update(&turn_sum_nll.to_bits().to_le_bytes());
            self.leaves.push(SumLeaf {
                token_count: turn_tokens,
                sum_nll_lb: turn_sum_nll,
                hash: *hasher.finalize().as_bytes(),
            });
            if self.leaves.len() > 256 {
                let drain = self.leaves.len() - 256;
                self.leaves.drain(..drain);
            }
        }

        Some(self.snapshot())
    }

    fn merkle_sum_root(&self) -> String {
        if self.leaves.is_empty() {
            return blake3::hash(b"freewill:vpp:empty:v1").to_hex().to_string();
        }
        let mut level: Vec<SumLeaf> = self.leaves.clone();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                let left = &pair[0];
                let right = pair.get(1).unwrap_or(left);
                let count = left.token_count + right.token_count;
                let sum = left.sum_nll_lb + right.sum_nll_lb;
                let mut h = blake3::Hasher::new();
                h.update(b"freewill:vpp:node:v1:");
                h.update(&left.hash);
                h.update(&right.hash);
                h.update(&count.to_le_bytes());
                h.update(&sum.to_bits().to_le_bytes());
                next.push(SumLeaf {
                    token_count: count,
                    sum_nll_lb: sum,
                    hash: *h.finalize().as_bytes(),
                });
            }
            level = next;
        }
        blake3::Hash::from(level[0].hash).to_hex().to_string()
    }

    #[must_use]
    pub fn snapshot(&self) -> VppSnapshot {
        let e_value = self.log_e_value.exp();
        let mean_nll_lb = if self.tokens_audited == 0 {
            0.0
        } else {
            self.total_nll_lb / (self.tokens_audited as f64)
        };
        let status = if self.tokens_audited == 0 {
            "idle"
        } else if e_value >= ALERT_THRESHOLD {
            "alert_downgrade"
        } else {
            "ok"
        };
        VppSnapshot {
            turns_audited: self.leaves.len() as u64,
            tokens_audited: self.tokens_audited,
            censored_tokens: self.censored_tokens,
            mean_nll_lb,
            baseline_nll: self.baseline_nll,
            e_value,
            alert_threshold: ALERT_THRESHOLD,
            status,
            merkle_sum_root: self.merkle_sum_root(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn computes_exact_censored_top_k_tail_lower_bound() {
        // top-K probs: 0.50, 0.30, 0.15 => sum = 0.95, residual = 0.05 < q_(K) = 0.15
        // tail_ub = min(0.15, 0.05) = 0.05 => NLL_lb = -ln(0.05) ~= 2.9957
        let lps = [0.50_f64.ln(), 0.30_f64.ln(), 0.15_f64.ln()];
        let (nll, censored) = VppAuditor::censored_top_k_nll_lb(None, &lps);
        assert!(censored);
        assert!((nll - (-0.05_f64.ln())).abs() < 1e-6);

        // top-K probs: 0.20, 0.10 => sum = 0.30, residual = 0.70 > q_(K) = 0.10
        // tail_ub = min(0.10, 0.70) = 0.10 => NLL_lb = -ln(0.10) ~= 2.3026
        let lps2 = [0.20_f64.ln(), 0.10_f64.ln()];
        let (nll2, censored2) = VppAuditor::censored_top_k_nll_lb(None, &lps2);
        assert!(censored2);
        assert!((nll2 - (-0.10_f64.ln())).abs() < 1e-6);
    }

    #[test]
    fn supermartingale_stays_ok_on_frontier_and_alerts_on_downgrade() {
        let mut ok_auditor = VppAuditor::default();
        let good_tokens: Vec<_> = (0..12)
            .map(|_| {
                json!({
                    "token": "scroll",
                    "top_logprobs": [
                        { "token": "scroll", "logprob": -0.2 },
                        { "token": "click", "logprob": -2.0 }
                    ]
                })
            })
            .collect();
        let snap_ok = ok_auditor.ingest_openai_logprobs(&good_tokens).unwrap();
        assert_eq!(snap_ok.status, "ok");
        assert!(snap_ok.e_value < 1.0);

        // Now feed censored high-NLL tokens simulating silent quantization/bait-and-switch.
        let mut bad_auditor = VppAuditor::default();
        let bad_tokens: Vec<_> = (0..16)
            .map(|_| {
                json!({
                    "token": "garbled",
                    "top_logprobs": [
                        { "token": "scroll", "logprob": (0.70_f64).ln() },
                        { "token": "click", "logprob": (0.299_f64).ln() }
                    ]
                })
            })
            .collect();
        let snap_bad = bad_auditor.ingest_openai_logprobs(&bad_tokens).unwrap();
        assert_eq!(snap_bad.status, "alert_downgrade");
        assert!(snap_bad.e_value >= 20.0);
        assert_eq!(snap_bad.censored_tokens, 16);
        assert_ne!(snap_ok.merkle_sum_root, snap_bad.merkle_sum_root);
    }
}
