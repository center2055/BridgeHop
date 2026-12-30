//! A10 warm standby for connect mode: a small pool of *pre-verified*
//! bridges kept warm (one isolated managed tor each, via
//! [`super::connect::ManagedTor`]) so failover does not wait for a cold
//! bootstrap, ordered by per-network memory from the store.
//!
//! Honesty rules:
//! - Only bridges with a prior VERIFIED/STABLE (S4/S5) record are
//!   admitted. A warm tor's SOCKS greeting / bootstrap percent is
//!   liveness of *our own* tor, never new bridge evidence (T2); this
//!   module never produces or upgrades a verdict.
//! - Ordering is per network label: same-label history first, then
//!   unlabelled, then other-label (a bridge verified elsewhere is still
//!   pre-verified, but it is not evidence about *this* network).
//!   Quarantined bridges (store §9.1) are excluded by the caller /
//!   [`order_preverified`] exclusion list, never silently re-admitted.
//! - Warming a bridge is a real network action visible to the provider
//!   (like verify); the pool size is therefore small and capped, and
//!   spawning is sequential. The CLI must surface that to the user
//!   before enabling standby (coordinator wiring, see module tests).

use std::collections::HashSet;
use std::time::Duration;

use super::advanced::ConnectUpstream;
use super::connect::{ManagedTor, UpstreamState};
use super::ranking::iran_starting_rank;
use super::{is_supported_for_verify, FailureCode, VerifyOptions, VerifyVerdict};
use crate::model::Bridge;
use crate::store::VerifiedLine;

/// Hard cap on warm tors: each is a full tor + PT process and a live
/// connection through a scarce bridge. Matches the CLI connect cap.
pub const MAX_WARM: usize = 4;

/// One pre-verified bridge candidate for the standby pool.
#[derive(Debug, Clone)]
pub struct PreVerified {
    pub bridge: Bridge,
    /// Must be `Verified` or `Stable`; anything else is filtered out.
    pub verdict: VerifyVerdict,
    /// Network label the S4/S5 pass was recorded on ('' = unlabelled).
    pub network_label: String,
    pub tested_unix: u64,
}

/// Build candidates from store `verified_lines` rows (already
/// VERIFIED/STABLE only, latest per bridge). Rows whose raw line no
/// longer parses, or whose verdict string is not VERIFIED/STABLE, are
/// dropped — never guessed at.
pub fn candidates_from_verified_lines(lines: &[VerifiedLine]) -> Vec<PreVerified> {
    lines
        .iter()
        .filter_map(|line| {
            let verdict = match line.verdict.as_str() {
                "VERIFIED" => VerifyVerdict::Verified,
                "STABLE" => VerifyVerdict::Stable,
                _ => return None,
            };
            let bridge = crate::parse::parse_bridge_line(&line.raw)?;
            if bridge.invalid_reason.is_some() {
                return None;
            }
            Some(PreVerified {
                bridge,
                verdict,
                network_label: line.network_label.clone(),
                tested_unix: line.tested_unix,
            })
        })
        .collect()
}

fn network_tier(candidate_label: &str, network_label: &str) -> u8 {
    if !network_label.is_empty() && candidate_label == network_label {
        0 // verified on this network
    } else if candidate_label.is_empty() || network_label.is_empty() {
        // Unlabelled history, or caller gave no label: no evidence
        // either way about this network.
        1
    } else {
        2 // verified on a different network
    }
}

/// Order pre-verified candidates for `network_label`, best first.
///
/// Filters: non-VERIFIED/STABLE, invalid or unsupported-for-verify
/// bridges, caller-excluded ids (e.g. quarantined on this network),
/// duplicate bridge ids, and duplicate non-fronted addr:port (T5: two
/// warm tors to the same endpoint waste a scarce bridge; fronted
/// transports share placeholder endpoints and are *not* deduped by
/// endpoint). Sort: network tier, STABLE before VERIFIED, most recent
/// test first, Iran starting order as tie-break, then input order.
pub fn order_preverified(
    candidates: Vec<PreVerified>,
    network_label: &str,
    excluded_ids: &HashSet<String>,
) -> Vec<Bridge> {
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_endpoints: HashSet<(String, u16)> = HashSet::new();
    let mut kept: Vec<(usize, PreVerified)> = Vec::new();
    for (i, cand) in candidates.into_iter().enumerate() {
        if !cand.verdict.is_verified()
            || cand.bridge.invalid_reason.is_some()
            || !is_supported_for_verify(&cand.bridge.transport)
            || excluded_ids.contains(&cand.bridge.id)
            || !seen_ids.insert(cand.bridge.id.clone())
        {
            continue;
        }
        if !cand.bridge.transport.is_fronted() {
            if let Some(ep) = &cand.bridge.endpoint {
                if !seen_endpoints.insert((ep.host.clone(), ep.port)) {
                    continue;
                }
            }
        }
        kept.push((i, cand));
    }
    kept.sort_by(|(ia, a), (ib, b)| {
        network_tier(&a.network_label, network_label)
            .cmp(&network_tier(&b.network_label, network_label))
            .then_with(|| {
                // STABLE (S5, re-passed later) before VERIFIED.
                let rank = |v: VerifyVerdict| u8::from(v != VerifyVerdict::Stable);
                rank(a.verdict).cmp(&rank(b.verdict))
            })
            .then_with(|| b.tested_unix.cmp(&a.tested_unix))
            .then_with(|| {
                iran_starting_rank(a.bridge.transport.token())
                    .cmp(&iran_starting_rank(b.bridge.transport.token()))
            })
            .then_with(|| ia.cmp(ib))
    });
    kept.into_iter().map(|(_, cand)| cand.bridge).collect()
}

/// Standby pool configuration.
#[derive(Debug, Clone, Copy)]
pub struct StandbyConfig {
    /// How many bridges to keep warm (1 active + rest standby).
    /// Clamped to `1..=MAX_WARM` by [`StandbyPool::new`].
    pub target_warm: usize,
    /// Per-upstream health-check timeout in [`StandbyPool::maintain`].
    pub health_timeout: Duration,
}

impl Default for StandbyConfig {
    fn default() -> Self {
        StandbyConfig {
            target_warm: 2,
            health_timeout: Duration::from_secs(5),
        }
    }
}

/// A warm upstream handle: one running isolated tor for one bridge.
/// Implemented by [`ManagedTor`]; tests use fakes.
pub trait WarmTor: Send {
    fn bridge_id(&self) -> &str;
    fn upstream(&self) -> ConnectUpstream;
    fn bootstrap_percent(&self) -> u8;
    fn is_running(&mut self) -> bool;
    /// Liveness of our own tor (process + SOCKS greeting), refreshing
    /// the bootstrap percent. Never bridge evidence (T2).
    fn health(&mut self, timeout: Duration) -> impl std::future::Future<Output = bool> + Send;
    fn shutdown(self) -> impl std::future::Future<Output = ()> + Send;
}

impl WarmTor for ManagedTor {
    fn bridge_id(&self) -> &str {
        &self.bridge_id
    }
    fn upstream(&self) -> ConnectUpstream {
        ManagedTor::upstream(self)
    }
    fn bootstrap_percent(&self) -> u8 {
        self.bootstrap_percent
    }
    fn is_running(&mut self) -> bool {
        ManagedTor::is_running(self)
    }
    async fn health(&mut self, timeout: Duration) -> bool {
        ManagedTor::health(self, timeout).await
    }
    async fn shutdown(self) {
        ManagedTor::shutdown(self).await
    }
}

/// Spawns a warm tor for one bridge. Implemented for real connect mode
/// by [`ManagedTorSpawner`]; tests use fakes.
pub trait WarmSpawner<H: WarmTor>: Send {
    fn spawn(
        &mut self,
        bridge: &Bridge,
    ) -> impl std::future::Future<Output = Result<H, FailureCode>> + Send;
}

/// Real spawner: one isolated managed tor per bridge (A9 lifecycle).
pub struct ManagedTorSpawner {
    pub opts: VerifyOptions,
    pub control_timeout: Duration,
}

impl WarmSpawner<ManagedTor> for ManagedTorSpawner {
    async fn spawn(&mut self, bridge: &Bridge) -> Result<ManagedTor, FailureCode> {
        ManagedTor::spawn(bridge, &self.opts, self.control_timeout).await
    }
}

struct Slot<H: WarmTor> {
    bridge: Bridge,
    handle: Option<H>,
    state: UpstreamState,
}

/// What one [`StandbyPool::maintain`] pass did, for honest reporting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StandbyReport {
    /// Bridge ids spawned (now warming/warm) in this pass.
    pub spawned: Vec<String>,
    /// Bridge ids whose spawn failed in this pass (backoff recorded).
    pub spawn_failed: Vec<String>,
    /// Bridge ids dropped as unhealthy/dead in this pass.
    pub dropped: Vec<String>,
    /// Warm bridge ids after the pass, in failover order.
    pub warm: Vec<String>,
    /// First ready (bootstrap 100%) warm bridge, if any.
    pub active: Option<String>,
}

/// Warm-standby pool over an ordered candidate list (best first, from
/// [`order_preverified`]). The first ready warm bridge is the active
/// upstream; the rest are standby and are promoted in order when the
/// active one dies, while [`StandbyPool::maintain`] refills the pool
/// from the next candidates (respecting per-bridge restart backoff).
pub struct StandbyPool<H: WarmTor> {
    config: StandbyConfig,
    slots: Vec<Slot<H>>,
}

impl<H: WarmTor> StandbyPool<H> {
    pub fn new(ordered: Vec<Bridge>, config: StandbyConfig) -> Self {
        let config = StandbyConfig {
            target_warm: config.target_warm.clamp(1, MAX_WARM),
            ..config
        };
        StandbyPool {
            config,
            slots: ordered
                .into_iter()
                .map(|bridge| Slot {
                    bridge,
                    handle: None,
                    state: UpstreamState::default(),
                })
                .collect(),
        }
    }

    pub fn target_warm(&self) -> usize {
        self.config.target_warm
    }

    pub fn candidate_ids(&self) -> Vec<&str> {
        self.slots.iter().map(|s| s.bridge.id.as_str()).collect()
    }

    fn warm_slots(&self) -> Vec<&Slot<H>> {
        // Failover order: ready (bootstrap 100%) first, then warming,
        // each in candidate order.
        let mut warm: Vec<&Slot<H>> = self.slots.iter().filter(|s| s.handle.is_some()).collect();
        warm.sort_by_key(|s| {
            s.handle
                .as_ref()
                .is_some_and(|h| h.bootstrap_percent() < 100)
        });
        warm
    }

    /// Warm bridge ids in failover order (active first).
    pub fn warm_ids(&self) -> Vec<String> {
        self.warm_slots()
            .iter()
            .map(|s| s.bridge.id.clone())
            .collect()
    }

    /// Standby (warm but not active) bridge ids, in promotion order.
    pub fn standby_ids(&self) -> Vec<String> {
        let warm = self.warm_ids();
        warm.into_iter().skip(1).collect()
    }

    /// The active bridge: first warm bridge at bootstrap 100%, if any.
    /// A still-bootstrapping tor is warming, not active.
    pub fn active_id(&self) -> Option<String> {
        self.warm_slots()
            .iter()
            .find(|s| {
                s.handle
                    .as_ref()
                    .is_some_and(|h| h.bootstrap_percent() >= 100)
            })
            .map(|s| s.bridge.id.clone())
    }

    /// Loopback SOCKS upstreams for the connect forwarder, failover
    /// order (ready first). Empty when nothing is warm.
    pub fn upstreams(&self) -> Vec<ConnectUpstream> {
        self.warm_slots()
            .iter()
            .filter_map(|s| s.handle.as_ref().map(|h| h.upstream()))
            .collect()
    }

    /// One maintenance pass: health-check warm tors (drop + shut down
    /// dead/unhealthy ones, recording backoff), then refill up to
    /// `target_warm` from the next candidates whose backoff is due,
    /// spawning sequentially. Promotion is implicit: [`Self::upstreams`]
    /// / [`Self::active_id`] always reflect the best remaining warm
    /// bridge, so a dropped active is replaced by the first standby
    /// without waiting for a refill spawn.
    pub async fn maintain<S: WarmSpawner<H>>(
        &mut self,
        spawner: &mut S,
        now_unix: u64,
    ) -> StandbyReport {
        let mut report = StandbyReport::default();
        // Health-check warm slots in candidate order.
        for slot in &mut self.slots {
            let Some(handle) = &mut slot.handle else {
                continue;
            };
            let healthy = handle.is_running() && handle.health(self.config.health_timeout).await;
            if healthy {
                slot.state.record_success();
            } else {
                let dead = slot.handle.take().expect("checked is_some");
                report.dropped.push(slot.bridge.id.clone());
                slot.state.record_failure(now_unix);
                dead.shutdown().await;
            }
        }
        // Refill sequentially up to the target.
        let mut warm = self.slots.iter().filter(|s| s.handle.is_some()).count();
        for slot in &mut self.slots {
            if warm >= self.config.target_warm {
                break;
            }
            if slot.handle.is_some() || !slot.state.retry_due(now_unix) {
                continue;
            }
            match spawner.spawn(&slot.bridge).await {
                Ok(handle) => {
                    slot.handle = Some(handle);
                    slot.state.record_success();
                    report.spawned.push(slot.bridge.id.clone());
                    warm += 1;
                }
                Err(_) => {
                    slot.state.record_failure(now_unix);
                    report.spawn_failed.push(slot.bridge.id.clone());
                    // Keep trying the next candidate in this pass: one
                    // dead bridge must not leave the pool cold while a
                    // later standby could warm. Backoff stops retries
                    // of the failed one until due.
                }
            }
        }
        report.warm = self.warm_ids();
        report.active = self.active_id();
        report
    }

    /// Shut down every warm tor (graceful, then kill; RAII temp-dir
    /// deletion is the handle's job). Cold candidates are untouched.
    pub async fn shutdown_all(&mut self) {
        for slot in &mut self.slots {
            if let Some(handle) = slot.handle.take() {
                handle.shutdown().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_bridge_line;
    use std::net::SocketAddr;

    fn cand(line: &str, verdict: VerifyVerdict, network: &str, tested_unix: u64) -> PreVerified {
        PreVerified {
            bridge: parse_bridge_line(line).unwrap(),
            verdict,
            network_label: network.into(),
            tested_unix,
        }
    }

    fn ids(bridges: &[Bridge]) -> Vec<String> {
        bridges.iter().map(|b| b.id.clone()).collect()
    }

    #[test]
    fn ordering_prefers_same_network_then_stable_then_recent() {
        let other = cand(
            "obfs4 1.1.1.1:443 cert=a iat-mode=0",
            VerifyVerdict::Stable,
            "cafe",
            9_999,
        );
        let unlabelled = cand(
            "obfs4 2.2.2.2:443 cert=b iat-mode=0",
            VerifyVerdict::Stable,
            "",
            9_999,
        );
        let same_old = cand(
            "obfs4 3.3.3.3:443 cert=c iat-mode=0",
            VerifyVerdict::Verified,
            "home",
            100,
        );
        let same_stable = cand(
            "obfs4 4.4.4.4:443 cert=d iat-mode=0",
            VerifyVerdict::Stable,
            "home",
            50,
        );
        let same_new = cand(
            "obfs4 5.5.5.5:443 cert=e iat-mode=0",
            VerifyVerdict::Verified,
            "home",
            200,
        );
        let expected = ids(&[
            same_stable.bridge.clone(),
            same_new.bridge.clone(),
            same_old.bridge.clone(),
            unlabelled.bridge.clone(),
            other.bridge.clone(),
        ]);
        let ordered = order_preverified(
            vec![other, unlabelled, same_old, same_stable, same_new],
            "home",
            &HashSet::new(),
        );
        assert_eq!(ids(&ordered), expected);
    }

    #[test]
    fn ordering_filters_unverified_quarantined_dupes_and_same_endpoint() {
        let good = cand(
            "obfs4 1.1.1.1:443 cert=a iat-mode=0",
            VerifyVerdict::Verified,
            "home",
            100,
        );
        // Same addr:port, different cert: T5 dedupe keeps the first.
        let same_endpoint = cand(
            "obfs4 1.1.1.1:443 cert=zzz iat-mode=0",
            VerifyVerdict::Stable,
            "home",
            999,
        );
        let not_verified = cand(
            "obfs4 2.2.2.2:443 cert=b iat-mode=0",
            VerifyVerdict::Bootstrapped,
            "home",
            999,
        );
        let quarantined = cand(
            "obfs4 3.3.3.3:443 cert=c iat-mode=0",
            VerifyVerdict::Verified,
            "home",
            999,
        );
        let excluded: HashSet<String> = [quarantined.bridge.id.clone()].into();
        let ordered = order_preverified(
            vec![
                good.clone(),
                same_endpoint,
                not_verified,
                quarantined,
                good.clone(),
            ],
            "home",
            &excluded,
        );
        assert_eq!(ids(&ordered), vec![good.bridge.id]);
    }

    #[test]
    fn candidates_from_store_lines_drop_non_verified_rows() {
        let lines = vec![
            VerifiedLine {
                raw: "obfs4 1.1.1.1:443 cert=a iat-mode=0".into(),
                transport: "obfs4".into(),
                verdict: "VERIFIED".into(),
                network_label: "home".into(),
                tested_unix: 10,
            },
            VerifiedLine {
                raw: "obfs4 2.2.2.2:443 cert=b iat-mode=0".into(),
                transport: "obfs4".into(),
                verdict: "FAILED".into(),
                network_label: "home".into(),
                tested_unix: 10,
            },
            VerifiedLine {
                raw: "# not a bridge line".into(),
                transport: "obfs4".into(),
                verdict: "STABLE".into(),
                network_label: "home".into(),
                tested_unix: 10,
            },
        ];
        let cands = candidates_from_verified_lines(&lines);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].network_label, "home");
    }

    // ---- Fake warm tor + spawner (no processes, no network) ----

    #[derive(Debug)]
    struct FakeTor {
        bridge_id: String,
        bootstrap: u8,
        running: bool,
        healthy: bool,
        port: u16,
    }

    impl WarmTor for FakeTor {
        fn bridge_id(&self) -> &str {
            &self.bridge_id
        }
        fn upstream(&self) -> ConnectUpstream {
            ConnectUpstream {
                label: self.bridge_id.clone(),
                socks_addr: SocketAddr::from(([127, 0, 0, 1], self.port)),
            }
        }
        fn bootstrap_percent(&self) -> u8 {
            self.bootstrap
        }
        fn is_running(&mut self) -> bool {
            self.running
        }
        async fn health(&mut self, _timeout: Duration) -> bool {
            self.healthy
        }
        async fn shutdown(self) {}
    }

    struct FakeSpawner {
        /// bridge_id -> bootstrap percent on spawn; absent = spawn fails.
        bootstrap: std::collections::HashMap<String, u8>,
        spawned: Vec<String>,
        next_port: u16,
    }

    impl WarmSpawner<FakeTor> for FakeSpawner {
        async fn spawn(&mut self, bridge: &Bridge) -> Result<FakeTor, FailureCode> {
            self.spawned.push(bridge.id.clone());
            match self.bootstrap.get(&bridge.id) {
                Some(&bootstrap) => {
                    self.next_port += 1;
                    Ok(FakeTor {
                        bridge_id: bridge.id.clone(),
                        bootstrap,
                        running: true,
                        healthy: true,
                        port: self.next_port,
                    })
                }
                None => Err(FailureCode::PtStartFailed),
            }
        }
    }

    fn pool_bridges(n: usize) -> Vec<Bridge> {
        (0..n)
            .map(|i| {
                parse_bridge_line(&format!("obfs4 10.0.0.{}:443 cert=c{i} iat-mode=0", i + 1))
                    .unwrap()
            })
            .collect()
    }

    #[tokio::test]
    async fn pool_warms_target_and_promotes_standby_on_active_death() {
        let bridges = pool_bridges(3);
        let (a, b, c) = (
            bridges[0].id.clone(),
            bridges[1].id.clone(),
            bridges[2].id.clone(),
        );
        let mut spawner = FakeSpawner {
            bootstrap: [(a.clone(), 100), (b.clone(), 100), (c.clone(), 100)].into(),
            spawned: Vec::new(),
            next_port: 20_000,
        };
        let mut pool = StandbyPool::<FakeTor>::new(
            bridges,
            StandbyConfig {
                target_warm: 2,
                health_timeout: Duration::from_millis(10),
            },
        );
        let report = pool.maintain(&mut spawner, 1_000).await;
        assert_eq!(report.spawned, vec![a.clone(), b.clone()]);
        assert_eq!(report.active.as_deref(), Some(a.as_str()));
        assert_eq!(pool.standby_ids(), vec![b.clone()]);
        assert_eq!(pool.upstreams().len(), 2);

        // Active dies: standby promotes immediately, pool refills with c.
        pool.slots[0].handle.as_mut().unwrap().healthy = false;
        let report = pool.maintain(&mut spawner, 1_010).await;
        assert_eq!(report.dropped, vec![a.clone()]);
        assert_eq!(report.spawned, vec![c.clone()]);
        assert_eq!(report.active.as_deref(), Some(b.as_str()));
        assert_eq!(pool.warm_ids(), vec![b.clone(), c.clone()]);

        pool.shutdown_all().await;
        assert!(pool.upstreams().is_empty());
    }

    #[tokio::test]
    async fn spawn_failure_backs_off_and_next_candidate_warms() {
        let bridges = pool_bridges(3);
        let (a, b, c) = (
            bridges[0].id.clone(),
            bridges[1].id.clone(),
            bridges[2].id.clone(),
        );
        // a cannot spawn; b and c can.
        let mut spawner = FakeSpawner {
            bootstrap: [(b.clone(), 100), (c.clone(), 100)].into(),
            spawned: Vec::new(),
            next_port: 21_000,
        };
        let mut pool = StandbyPool::<FakeTor>::new(bridges, StandbyConfig::default());
        let report = pool.maintain(&mut spawner, 1_000).await;
        assert_eq!(report.spawn_failed, vec![a.clone()]);
        assert_eq!(report.warm, vec![b.clone(), c.clone()]);

        // Within backoff (1s after first failure) a is not retried even
        // if a warm slot frees up.
        pool.slots[1].handle.as_mut().unwrap().running = false;
        spawner.spawned.clear();
        let report = pool.maintain(&mut spawner, 1_000).await;
        assert_eq!(report.dropped, vec![b.clone()]);
        assert!(
            !spawner.spawned.contains(&a),
            "backoff must hold: {:?}",
            spawner.spawned
        );
        // After backoff it is retried (and fails again, recorded).
        let report = pool.maintain(&mut spawner, 1_002).await;
        assert_eq!(report.spawn_failed, vec![a]);
    }

    #[tokio::test]
    async fn warming_tor_is_not_active_until_bootstrap_100() {
        let bridges = pool_bridges(2);
        let (a, b) = (bridges[0].id.clone(), bridges[1].id.clone());
        let mut spawner = FakeSpawner {
            bootstrap: [(a.clone(), 45), (b.clone(), 100)].into(),
            spawned: Vec::new(),
            next_port: 22_000,
        };
        let mut pool = StandbyPool::<FakeTor>::new(bridges, StandbyConfig::default());
        let report = pool.maintain(&mut spawner, 1_000).await;
        // Ready standby outranks the still-bootstrapping first candidate.
        assert_eq!(report.active.as_deref(), Some(b.as_str()));
        assert_eq!(pool.warm_ids(), vec![b, a]);
        assert_eq!(pool.target_warm(), 2);
    }

    #[test]
    fn target_warm_is_clamped() {
        let pool = StandbyPool::<FakeTor>::new(
            pool_bridges(1),
            StandbyConfig {
                target_warm: 99,
                ..Default::default()
            },
        );
        assert_eq!(pool.target_warm(), MAX_WARM);
        let pool = StandbyPool::<FakeTor>::new(
            pool_bridges(1),
            StandbyConfig {
                target_warm: 0,
                ..Default::default()
            },
        );
        assert_eq!(pool.target_warm(), 1);
    }
}
