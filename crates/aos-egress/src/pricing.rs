//! Provider model pricing table and overflow-safe micro-USD cost accounting.
//!
//! All monetary values are stored in integer `micro_usd` (`1 USD = 1_000_000 micro_usd`) to
//! avoid floating-point drift across concurrent `AtomicU64` budget reservations and settlements.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Pricing rates expressed in micro-USD per 1,000,000 tokens (`$1.00 = 1_000_000 micro_usd`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRate {
    pub input_micro_usd_per_mtok: u64,
    pub output_micro_usd_per_mtok: u64,
    pub cached_input_micro_usd_per_mtok: u64,
}

impl Default for ModelRate {
    fn default() -> Self {
        // Conservative default fallback ($3 / MTok input, $15 / MTok output, $0.30 / MTok cached).
        Self {
            input_micro_usd_per_mtok: 3_000_000,
            output_micro_usd_per_mtok: 15_000_000,
            cached_input_micro_usd_per_mtok: 300_000,
        }
    }
}

/// Configurable model pricing registry with built-in defaults and per-model overrides.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelPricingTable {
    #[serde(default)]
    pub overrides: BTreeMap<String, ModelRate>,
}

impl ModelPricingTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_overrides(overrides: impl IntoIterator<Item = (String, ModelRate)>) -> Self {
        Self {
            overrides: overrides.into_iter().collect(),
        }
    }

    /// Resolves the active `ModelRate` for `model` (checks exact case-insensitive override first,
    /// then built-in provider family prefixes, then `ModelRate::default()`).
    pub fn rate_for(&self, model: &str) -> ModelRate {
        let trimmed = model.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some((_, rate)) = self
            .overrides
            .iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(trimmed))
        {
            return *rate;
        }
        // Check longer override substring matches deterministically (lexicographic tie-break).
        let mut best_override: Option<(usize, String, ModelRate)> = None;
        for (pattern, rate) in &self.overrides {
            let p_lower = pattern.trim().to_ascii_lowercase();
            if !p_lower.is_empty() && lower.contains(&p_lower) {
                let better = best_override.as_ref().is_none_or(|(best_len, best_pat, _)| {
                    p_lower.len() > *best_len
                        || (p_lower.len() == *best_len && p_lower < *best_pat)
                });
                if better {
                    best_override = Some((p_lower.len(), p_lower, *rate));
                }
            }
        }
        if let Some((_, _, rate)) = best_override {
            return rate;
        }

        Self::builtin_rate_for(&lower)
    }

    fn contains_model_token(lower: &str, token: &str) -> bool {
        let bytes = lower.as_bytes();
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(token) {
            let start = from + rel;
            let end = start + token.len();
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
            from = start + 1;
        }
        false
    }

    fn has_local_ollama_tag(lower: &str) -> bool {
        let Some((_, tag)) = lower.rsplit_once(':') else {
            return false;
        };
        if tag == "latest"
            || tag.starts_with("q4")
            || tag.starts_with("q5")
            || tag.starts_with("q6")
            || tag.starts_with("q8")
            || tag == "fp16"
        {
            return true;
        }
        // Ollama parameter-size tags like `:3b`, `:7b`, `:8b`, `:14b`, `:32b`, `:70b`, `:1.5b`.
        let Some(prefix) = tag.strip_suffix('b') else {
            return false;
        };
        !prefix.is_empty()
            && prefix.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && prefix.bytes().any(|b| b.is_ascii_digit())
    }

    fn builtin_rate_for(lower: &str) -> ModelRate {
        if lower.contains("ollama")
            || lower.contains("vllm")
            || lower.contains("lmstudio")
            || lower.contains("lm-studio")
            || Self::has_local_ollama_tag(lower)
        {
            ModelRate {
                input_micro_usd_per_mtok: 0,
                output_micro_usd_per_mtok: 0,
                cached_input_micro_usd_per_mtok: 0,
            }
        } else if lower.contains("llama") {
            if lower.contains("405b") {
                ModelRate {
                    input_micro_usd_per_mtok: 2_000_000,
                    output_micro_usd_per_mtok: 2_000_000,
                    cached_input_micro_usd_per_mtok: 500_000,
                }
            } else if lower.contains("8b") || lower.contains("3b") || lower.contains("1b") {
                ModelRate {
                    input_micro_usd_per_mtok: 50_000,
                    output_micro_usd_per_mtok: 80_000,
                    cached_input_micro_usd_per_mtok: 12_500,
                }
            } else {
                ModelRate {
                    input_micro_usd_per_mtok: 590_000,
                    output_micro_usd_per_mtok: 790_000,
                    cached_input_micro_usd_per_mtok: 147_500,
                }
            }
        } else if lower.contains("qwen") {
            if lower.contains("qwen-max") || lower.contains("qwen3-max") {
                ModelRate {
                    input_micro_usd_per_mtok: 1_600_000,
                    output_micro_usd_per_mtok: 6_400_000,
                    cached_input_micro_usd_per_mtok: 400_000,
                }
            } else if lower.contains("coder") || lower.contains("235b") || lower.contains("480b") {
                ModelRate {
                    input_micro_usd_per_mtok: 600_000,
                    output_micro_usd_per_mtok: 2_400_000,
                    cached_input_micro_usd_per_mtok: 150_000,
                }
            } else {
                ModelRate {
                    input_micro_usd_per_mtok: 400_000,
                    output_micro_usd_per_mtok: 1_200_000,
                    cached_input_micro_usd_per_mtok: 100_000,
                }
            }
        } else if lower.contains("opus-4-5")
            || lower.contains("opus-4.5")
            || lower.contains("opus-4-6")
            || lower.contains("opus-4.6")
        {
            ModelRate {
                input_micro_usd_per_mtok: 5_000_000,
                output_micro_usd_per_mtok: 25_000_000,
                cached_input_micro_usd_per_mtok: 500_000,
            }
        } else if lower.contains("claude-opus")
            || lower.contains("claude-3-opus")
            || lower.contains("opus-4")
        {
            ModelRate {
                input_micro_usd_per_mtok: 15_000_000,
                output_micro_usd_per_mtok: 75_000_000,
                cached_input_micro_usd_per_mtok: 1_500_000,
            }
        } else if lower.contains("claude-sonnet")
            || lower.contains("claude-3-7-sonnet")
            || lower.contains("claude-3-5-sonnet")
            || lower.contains("claude-3-sonnet")
            || lower.contains("sonnet-4")
        {
            ModelRate {
                input_micro_usd_per_mtok: 3_000_000,
                output_micro_usd_per_mtok: 15_000_000,
                cached_input_micro_usd_per_mtok: 300_000,
            }
        } else if lower.contains("claude-3-haiku") {
            ModelRate {
                input_micro_usd_per_mtok: 250_000,
                output_micro_usd_per_mtok: 1_250_000,
                cached_input_micro_usd_per_mtok: 30_000,
            }
        } else if lower.contains("claude-haiku-4") || lower.contains("haiku-4") {
            ModelRate {
                input_micro_usd_per_mtok: 1_000_000,
                output_micro_usd_per_mtok: 5_000_000,
                cached_input_micro_usd_per_mtok: 100_000,
            }
        } else if lower.contains("claude-haiku")
            || lower.contains("claude-3-5-haiku")
            || lower.contains("haiku-")
        {
            ModelRate {
                input_micro_usd_per_mtok: 800_000,
                output_micro_usd_per_mtok: 4_000_000,
                cached_input_micro_usd_per_mtok: 80_000,
            }
        } else if lower.contains("o4-mini") {
            ModelRate {
                input_micro_usd_per_mtok: 1_100_000,
                output_micro_usd_per_mtok: 4_400_000,
                cached_input_micro_usd_per_mtok: 275_000,
            }
        } else if lower.contains("o3-mini") {
            ModelRate {
                input_micro_usd_per_mtok: 1_100_000,
                output_micro_usd_per_mtok: 4_400_000,
                cached_input_micro_usd_per_mtok: 550_000,
            }
        } else if Self::contains_model_token(lower, "o3") {
            ModelRate {
                input_micro_usd_per_mtok: 2_000_000,
                output_micro_usd_per_mtok: 8_000_000,
                cached_input_micro_usd_per_mtok: 500_000,
            }
        } else if lower.contains("gpt-5-nano") {
            ModelRate {
                input_micro_usd_per_mtok: 50_000,
                output_micro_usd_per_mtok: 400_000,
                cached_input_micro_usd_per_mtok: 5_000,
            }
        } else if lower.contains("gpt-5-mini") {
            ModelRate {
                input_micro_usd_per_mtok: 250_000,
                output_micro_usd_per_mtok: 2_000_000,
                cached_input_micro_usd_per_mtok: 25_000,
            }
        } else if lower.contains("gpt-5") {
            ModelRate {
                input_micro_usd_per_mtok: 1_250_000,
                output_micro_usd_per_mtok: 10_000_000,
                cached_input_micro_usd_per_mtok: 125_000,
            }
        } else if lower.contains("gpt-4.1-nano") {
            ModelRate {
                input_micro_usd_per_mtok: 100_000,
                output_micro_usd_per_mtok: 400_000,
                cached_input_micro_usd_per_mtok: 25_000,
            }
        } else if lower.contains("gpt-4.1-mini") || lower.contains("gpt-4o-mini") {
            ModelRate {
                input_micro_usd_per_mtok: 400_000,
                output_micro_usd_per_mtok: 1_600_000,
                cached_input_micro_usd_per_mtok: 100_000,
            }
        } else if lower.contains("gpt-4.1") || lower.contains("gpt-4o") {
            ModelRate {
                input_micro_usd_per_mtok: 2_500_000,
                output_micro_usd_per_mtok: 10_000_000,
                cached_input_micro_usd_per_mtok: 1_250_000,
            }
        } else if lower.contains("gemini") && lower.contains("flash-lite") {
            ModelRate {
                input_micro_usd_per_mtok: 100_000,
                output_micro_usd_per_mtok: 400_000,
                cached_input_micro_usd_per_mtok: 25_000,
            }
        } else if lower.contains("gemini-3-flash")
            || lower.contains("gemini-2.5-flash")
            || lower.contains("gemini-flash")
            || (lower.contains("gemini") && lower.contains("flash"))
        {
            ModelRate {
                input_micro_usd_per_mtok: 300_000,
                output_micro_usd_per_mtok: 2_500_000,
                cached_input_micro_usd_per_mtok: 75_000,
            }
        } else if lower.contains("gemini-2.5-pro") || lower.contains("gemini-3") {
            ModelRate {
                input_micro_usd_per_mtok: 1_250_000,
                output_micro_usd_per_mtok: 10_000_000,
                cached_input_micro_usd_per_mtok: 312_500,
            }
        } else if lower.contains("deepseek") {
            ModelRate {
                input_micro_usd_per_mtok: 280_000,
                output_micro_usd_per_mtok: 1_100_000,
                cached_input_micro_usd_per_mtok: 70_000,
            }
        } else {
            ModelRate::default()
        }
    }

    /// Computes ceiling cost in `micro_usd` using widening `u128` arithmetic.
    pub fn compute_cost_micro_usd(
        &self,
        model: &str,
        input_tokens: u64,
        output_tokens: u64,
        cached_input_tokens: u64,
    ) -> u64 {
        let rate = self.rate_for(model);
        let in_scaled = u128::from(input_tokens) * u128::from(rate.input_micro_usd_per_mtok);
        let out_scaled = u128::from(output_tokens) * u128::from(rate.output_micro_usd_per_mtok);
        let cached_scaled =
            u128::from(cached_input_tokens) * u128::from(rate.cached_input_micro_usd_per_mtok);
        let total = in_scaled
            .saturating_add(out_scaled)
            .saturating_add(cached_scaled);
        if total == 0 {
            0
        } else {
            let quotient = total / 1_000_000;
            let remainder = total % 1_000_000;
            let micro = quotient.saturating_add(if remainder == 0 { 0 } else { 1 });
            u64::try_from(micro).unwrap_or(u64::MAX)
        }
    }

    /// Conservative pre-flight cost reservation for estimated input tokens before streaming begins.
    pub fn estimate_preflight_cost_micro_usd(&self, model: &str, estimated_input_tokens: u64) -> u64 {
        self.compute_cost_micro_usd(model, estimated_input_tokens, 0, 0)
    }

    /// Pre-flight cost reservation accounting for both estimated input tokens and reserved
    /// output tokens (`max_tokens` / `max_completion_tokens` / default cap).
    pub fn estimate_preflight_cost_with_output_micro_usd(
        &self,
        model: &str,
        estimated_input_tokens: u64,
        estimated_output_tokens: u64,
    ) -> u64 {
        self.compute_cost_micro_usd(model, estimated_input_tokens, estimated_output_tokens, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pricing_table_resolves_builtin_overrides_and_avoids_overflow() {
        let mut overrides = std::collections::HashMap::new();
        overrides.insert(
            "custom-test-model".to_string(),
            ModelRate {
                input_micro_usd_per_mtok: 2_000_000,
                output_micro_usd_per_mtok: 8_000_000,
                cached_input_micro_usd_per_mtok: 200_000,
            },
        );
        let table = ModelPricingTable::with_overrides(overrides);
        assert_eq!(
            table.rate_for("claude-opus-4-6").output_micro_usd_per_mtok,
            25_000_000
        );
        assert_eq!(
            table.rate_for("claude-opus-4-5").input_micro_usd_per_mtok,
            5_000_000
        );
        assert_eq!(
            table.rate_for("claude-opus-4-1").output_micro_usd_per_mtok,
            75_000_000
        );
        assert_eq!(
            table.rate_for("claude-3-opus-20240229").output_micro_usd_per_mtok,
            75_000_000
        );
        assert_eq!(
            table.rate_for("claude-3-5-sonnet-20241022").input_micro_usd_per_mtok,
            3_000_000
        );
        assert_eq!(
            table.rate_for("claude-3-haiku-20240307").input_micro_usd_per_mtok,
            250_000
        );
        assert_eq!(
            table.rate_for("claude-3-5-haiku-20241022").input_micro_usd_per_mtok,
            800_000
        );
        assert_eq!(
            table.rate_for("claude-haiku-4-5-20251001").input_micro_usd_per_mtok,
            1_000_000
        );
        assert_eq!(
            table.rate_for("gpt-4o-mini").input_micro_usd_per_mtok,
            400_000
        );
        // o3 word boundary: unrelated models containing "o3" substring must not match o3 rate
        assert_eq!(table.rate_for("o3").input_micro_usd_per_mtok, 2_000_000);
        assert_eq!(table.rate_for("openai/o3-2025-04-16").input_micro_usd_per_mtok, 2_000_000);
        assert_eq!(table.rate_for("custom-foo3-model").input_micro_usd_per_mtok, ModelRate::default().input_micro_usd_per_mtok);
        // gemini-3-flash / gemini-2.5-flash must match flash before gemini-3 / pro
        assert_eq!(table.rate_for("gemini-3-flash").input_micro_usd_per_mtok, 300_000);
        assert_eq!(table.rate_for("gemini-3.0-flash").input_micro_usd_per_mtok, 300_000);
        assert_eq!(table.rate_for("gemini-2.5-flash").input_micro_usd_per_mtok, 300_000);
        assert_eq!(table.rate_for("gemini-3-pro").input_micro_usd_per_mtok, 1_250_000);
        // gpt-5-mini / gpt-5-nano / gpt-4.1-nano must match before gpt-5 / gpt-4.1
        assert_eq!(table.rate_for("gpt-5-nano").input_micro_usd_per_mtok, 50_000);
        assert_eq!(table.rate_for("gpt-5-mini").input_micro_usd_per_mtok, 250_000);
        assert_eq!(table.rate_for("gpt-5").input_micro_usd_per_mtok, 1_250_000);
        assert_eq!(table.rate_for("gpt-4.1-nano").input_micro_usd_per_mtok, 100_000);
        assert_eq!(table.rate_for("gpt-4.1").input_micro_usd_per_mtok, 2_500_000);
        // Free local models must bill at $0
        for local in [
            "ollama/qwen3:32b",
            "ollama/llama-3.3-70b-instruct",
            "qwen2.5-coder:14b",
            "vllm/deepseek-r1",
            "lmstudio/mistral",
            "deepseek-r1:latest",
        ] {
            let r = table.rate_for(local);
            assert_eq!(
                (r.input_micro_usd_per_mtok, r.output_micro_usd_per_mtok, r.cached_input_micro_usd_per_mtok),
                (0, 0, 0),
                "expected $0 rate for local model {local}"
            );
            assert_eq!(table.compute_cost_micro_usd(local, 100_000, 50_000, 10_000), 0);
        }
        // Hosted Llama and Qwen models must have non-zero pricing.
        for hosted in [
            "llama-3.3-70b-instruct",
            "llama-3.3-70b-versatile",
            "meta-llama/llama-3.1-8b-instruct",
            "qwen/qwen-2.5-72b-instruct",
            "qwen3-coder-480b",
        ] {
            let r = table.rate_for(hosted);
            assert!(
                r.input_micro_usd_per_mtok > 0 && r.output_micro_usd_per_mtok > 0,
                "expected non-zero hosted rate for {hosted}, got {r:?}"
            );
        }
        assert_eq!(
            table.compute_cost_micro_usd("custom-test-model", 1_000_000, 500_000, 500_000),
            2_000_000 + 4_000_000 + 100_000
        );
        assert_eq!(
            table.estimate_preflight_cost_with_output_micro_usd("claude-3-opus-20240229", 1_000, 2_000),
            15_000 + 150_000
        );
        // $2 / MTok => 2 micro_usd per single input token; $0.20 / MTok cached => rounds up to 1.
        assert_eq!(
            table.compute_cost_micro_usd("custom-test-model", 1, 0, 0),
            2
        );
        assert_eq!(
            table.compute_cost_micro_usd("custom-test-model", 0, 0, 1),
            1
        );
        assert_eq!(table.compute_cost_micro_usd("custom-test-model", 0, 0, 0), 0);
        // Very large token counts saturate cleanly without panic.
        let huge = table.compute_cost_micro_usd("claude-opus-4-6", u64::MAX, u64::MAX, 0);
        assert_eq!(huge, u64::MAX);
    }
}
