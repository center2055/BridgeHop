//! Ranking basics (SPEC §9.1): decay-weighted Beta posterior, Thompson
//! sampling with a seedable RNG (fixed seed in tests), quarantine schedule.
//! Pure functions; Wilson lower bound lives in `store`.

/// One past probe outcome at a given verification level. Cancelled and
/// unsupported outcomes must never be fed in as failures (D13).
#[derive(Debug, Clone, Copy)]
pub struct Outcome {
    pub success: bool,
    pub age_hours: f64,
}

/// Decay weight w = 0.5^(age_hours/24): a day-old result counts half.
pub fn decay_weight(age_hours: f64) -> f64 {
    0.5f64.powf(age_hours.max(0.0) / 24.0)
}

/// Beta posterior parameters with a uniform prior (alpha0 = beta0 = 1):
/// alpha = 1 + Σ w·success, beta = 1 + Σ w·failure.
pub fn beta_posterior(outcomes: &[Outcome]) -> (f64, f64) {
    let mut alpha = 1.0;
    let mut beta = 1.0;
    for o in outcomes {
        let w = decay_weight(o.age_hours);
        if o.success {
            alpha += w;
        } else {
            beta += w;
        }
    }
    (alpha, beta)
}

/// Small deterministic RNG (xorshift64*) so Thompson sampling is
/// reproducible in tests with a fixed seed.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in (0, 1).
    pub fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
    fn next_normal(&mut self) -> f64 {
        // Box–Muller.
        let u1 = self.next_f64();
        let u2 = self.next_f64();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
    /// Gamma(shape, 1) via Marsaglia–Tsang; shape >= 1 here (prior ensures).
    fn next_gamma(&mut self, shape: f64) -> f64 {
        if shape < 1.0 {
            let u = self.next_f64();
            return self.next_gamma(shape + 1.0) * u.powf(1.0 / shape);
        }
        let d = shape - 1.0 / 3.0;
        let c = 1.0 / (9.0 * d).sqrt();
        loop {
            let x = self.next_normal();
            let v = (1.0 + c * x).powi(3);
            if v <= 0.0 {
                continue;
            }
            let u = self.next_f64();
            if u < 1.0 - 0.0331 * x.powi(4) {
                return d * v;
            }
            if u.ln() < 0.5 * x * x + d * (1.0 - v + v.ln()) {
                return d * v;
            }
        }
    }
    /// Thompson sample from Beta(alpha, beta).
    pub fn sample_beta(&mut self, alpha: f64, beta: f64) -> f64 {
        let a = self.next_gamma(alpha);
        let b = self.next_gamma(beta);
        if a + b == 0.0 {
            0.5
        } else {
            a / (a + b)
        }
    }
}

/// Quarantine after 3 real failures on a healthy network (§9.1): retry
/// after 30 min, 2 h, 8 h, 24 h, then every 72 h. Released only by a
/// fresh S4 pass (caller enforces; this only schedules).
pub fn quarantine_retry_delay_secs(consecutive_failures: u32) -> Option<u64> {
    match consecutive_failures {
        0..=2 => None,
        3 => Some(30 * 60),
        4 => Some(2 * 3600),
        5 => Some(8 * 3600),
        6 => Some(24 * 3600),
        _ => Some(72 * 3600),
    }
}

/// Iran starting order (assumption, §9.1 — local results override):
/// WebTunnel, obfs4, Snowflake, dnstt, then the rest.
pub fn iran_starting_rank(transport_token: &str) -> u8 {
    match transport_token {
        "webtunnel" => 0,
        "obfs4" => 1,
        "snowflake" => 2,
        "dnstt" => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decay_and_posterior() {
        assert!((decay_weight(0.0) - 1.0).abs() < 1e-9);
        assert!((decay_weight(24.0) - 0.5).abs() < 1e-9);
        assert!((decay_weight(48.0) - 0.25).abs() < 1e-9);
        let (a, b) = beta_posterior(&[
            Outcome {
                success: true,
                age_hours: 0.0,
            },
            Outcome {
                success: false,
                age_hours: 24.0,
            },
        ]);
        assert!((a - 2.0).abs() < 1e-9);
        assert!((b - 1.5).abs() < 1e-9);
    }

    #[test]
    fn thompson_fixed_seed_is_reproducible_and_sane() {
        let mut r1 = Rng::new(42);
        let mut r2 = Rng::new(42);
        for _ in 0..16 {
            assert_eq!(r1.sample_beta(2.0, 5.0), r2.sample_beta(2.0, 5.0));
        }
        // Strong posterior samples near 1, weak near 0 (mean check, seeded).
        let mut r = Rng::new(7);
        let mean: f64 = (0..2000).map(|_| r.sample_beta(99.0, 2.0)).sum::<f64>() / 2000.0;
        assert!(mean > 0.95, "mean {mean}");
        let mut r = Rng::new(7);
        let mean: f64 = (0..2000).map(|_| r.sample_beta(2.0, 99.0)).sum::<f64>() / 2000.0;
        assert!(mean < 0.05, "mean {mean}");
    }

    #[test]
    fn quarantine_schedule_matches_spec() {
        assert_eq!(quarantine_retry_delay_secs(2), None);
        assert_eq!(quarantine_retry_delay_secs(3), Some(1800));
        assert_eq!(quarantine_retry_delay_secs(4), Some(7200));
        assert_eq!(quarantine_retry_delay_secs(5), Some(28800));
        assert_eq!(quarantine_retry_delay_secs(6), Some(86400));
        assert_eq!(quarantine_retry_delay_secs(20), Some(259200));
    }
}
