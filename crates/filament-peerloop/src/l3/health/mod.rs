//! One overlay health decision and the single owner that carries it out.
//!
//! The decision is pure: desired owned facts plus live observed facts produce
//! one action. The coordinator is one serialized, coalescing task per endpoint:
//! failed TUN sends, reader loss, startup and environment-change triggers only
//! wake it; they never run probes or repairs on the caller.

pub(crate) mod observe;

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

#[cfg(test)]
use std::sync::atomic::AtomicU64;
use anyhow::Result;
use tokio::sync::mpsc;
#[cfg(test)]
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::host::{LogSink, Tone};

/// One owned overlay address, and the route that must point at the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Asset {
    pub address: IpAddr,
    pub address_cidr: String,
    pub prefix: String,
    pub route_owned: bool,
}

/// What this endpoint owns in the OS right now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Desired {
    pub kernel: bool,
    pub dev: String,
    /// The kernel index of the device this process opened: an interface
    /// named `dev` is ours only if it still has this index.
    pub index: Option<u32>,
    pub assets: Vec<Asset>,
    pub registration: bool,
}

/// Live OS facts for one owned asset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct AssetState {
    pub address: bool,
    pub route: bool,
    pub conflict: bool,
}

/// Live OS facts and endpoint liveness.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Observed {
    pub endpoint_live: bool,
    pub device_present: bool,
    pub assets: Vec<AssetState>,
    /// `None` when the live DNS check itself failed: that must never gate the
    /// endpoint or address/route decisions.
    pub registration_intact: Option<bool>,
}

/// Owned facts missing from the OS, in dependency order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Repairs {
    pub addresses: Vec<String>,
    pub routes: Vec<String>,
    pub registration: bool,
    /// Assets another interface owns: reported, never overwritten, and never
    /// allowed to block repairs of a different asset.
    pub conflicts: Vec<String>,
}

impl Repairs {
    fn has_work(&self) -> bool {
        !self.addresses.is_empty() || !self.routes.is_empty() || self.registration
    }
}

/// The one overlay health decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Consistent,
    Repair(Repairs),
    EndpointLost,
    Conflict,
}

/// Decide from desired owned facts and live OS truth. Pure.
pub(super) fn decide(desired: &Desired, observed: &Observed) -> Decision {
    if !desired.kernel {
        return if observed.endpoint_live {
            Decision::Consistent
        } else {
            Decision::EndpointLost
        };
    }
    if !observed.endpoint_live || !observed.device_present {
        return Decision::EndpointLost;
    }
    let mut repairs = Repairs::default();
    for (want, got) in desired.assets.iter().zip(&observed.assets) {
        if got.conflict {
            repairs.conflicts.push(want.prefix.clone());
            continue;
        }
        if !got.address {
            repairs.addresses.push(want.address_cidr.clone());
        }
        if want.route_owned && !got.route {
            repairs.routes.push(want.prefix.clone());
        }
    }
    if desired.registration && observed.registration_intact == Some(false) {
        repairs.registration = true;
    }
    if repairs.has_work() {
        Decision::Repair(repairs)
    } else if !repairs.conflicts.is_empty() {
        Decision::Conflict
    } else {
        Decision::Consistent
    }
}

/// What the coordinator needs from an endpoint to observe and carry out the
/// decision. Implemented by `L3` in production and by a scripted backend in tests.
#[async_trait::async_trait]
pub(super) trait Backend: Send + Sync {
    fn desired(&self) -> Desired;
    async fn observe(&self, desired: &Desired) -> Result<Observed>;
    async fn add_address(&self, cidr: &str, dev: &str) -> Result<()>;
    async fn add_route(&self, prefix: &str, dev: &str) -> Result<()>;
    async fn repair_registration(&self, dev: &str) -> Result<()>;
    async fn reopen(&self) -> Result<()>;
}

struct Signal {
    log: Arc<dyn LogSink>,
    #[cfg(test)]
    requested: AtomicU64,
    #[cfg(test)]
    completed: watch::Sender<u64>,
}

/// The notifying handle held by the endpoint's reader, pumps and event worker.
#[derive(Clone)]
pub(super) struct Health {
    tx: mpsc::Sender<()>,
    shared: Arc<Signal>,
}

/// The receiving half, consumed once when the endpoint's owner task starts.
pub(super) struct Owner {
    rx: mpsc::Receiver<()>,
    shared: Arc<Signal>,
}

pub(super) fn channel(log: Arc<dyn LogSink>) -> (Health, Owner) {
    let (tx, rx) = mpsc::channel(1);
    #[cfg(test)]
    let (completed, _) = watch::channel(0u64);
    let shared = Arc::new(Signal {
        log,
        #[cfg(test)]
        requested: AtomicU64::new(0),
        #[cfg(test)]
        completed,
    });
    (Health { tx, shared: Arc::clone(&shared) }, Owner { rx, shared })
}

impl Health {
    /// Queue a health check without blocking. Coalesced with any pending or
    /// running check; never probes or repairs on the caller.
    pub(super) fn request(&self) {
        #[cfg(test)]
        self.shared.requested.fetch_add(1, Ordering::AcqRel);
        let _ = self.tx.try_send(());
    }

    /// Request a check and wait until a check observed state after this call.
    #[cfg(test)]
    pub(super) async fn check(&self) {
        let seq = self.shared.requested.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.tx.try_send(());
        let mut seen = self.shared.completed.subscribe();
        while *seen.borrow_and_update() < seq {
            if seen.changed().await.is_err() {
                break;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn requests(&self) -> u64 {
        self.shared.requested.load(Ordering::Acquire)
    }
}

impl Owner {
    /// Start the single serialized, coalescing owner task. It holds only a weak
    /// endpoint so dropping the endpoint lets it exit.
    pub(super) fn spawn<B: Backend + 'static>(self, backend: Weak<B>) -> JoinHandle<()> {
        let Owner { mut rx, shared } = self;
        tokio::spawn(async move {
            let mut last: Option<String> = None;
            loop {
                if rx.recv().await.is_none() {
                    return;
                }
                let Some(backend) = backend.upgrade() else {
                    #[cfg(test)]
                    {
                        let target = shared.requested.load(Ordering::Acquire);
                        let _ = shared.completed.send(target);
                    }
                    return;
                };
                #[cfg(test)]
                let target = shared.requested.load(Ordering::Acquire);
                check_once(backend.as_ref(), &shared, &mut last).await;
                #[cfg(test)]
                let _ = shared.completed.send(target);
                drop(backend);
            }
        })
    }
}

async fn check_once<B: Backend + ?Sized>(backend: &B, shared: &Signal, last: &mut Option<String>) {
    let desired = backend.desired();
    let observed = match backend.observe(&desired).await {
        Ok(observed) => observed,
        Err(e) => {
            report(
                shared,
                last,
                &format!("overlay health: could not inspect {}: {e:#}", desired.dev),
            );
            return;
        }
    };
    match decide(&desired, &observed) {
        Decision::Consistent => {
            *last = None;
        }
        Decision::Conflict => {
            report(
                shared,
                last,
                &format!(
                    "overlay health: foreign owner overlaps {}'s overlay address or route; refusing to overwrite it",
                    desired.dev
                ),
            );
        }
        Decision::EndpointLost => {
            report(
                shared,
                last,
                &format!("overlay health: endpoint {} is gone; reopening it", desired.dev),
            );
            match backend.reopen().await {
                Ok(()) => {
                    *last = None;
                    shared.log.say(&format!(
                        "  {} overlay health: endpoint {} reopened",
                        shared.log.paint(Tone::Ok, shared.log.glyph_ok()),
                        desired.dev
                    ));
                }
                Err(e) => {
                    report(
                        shared,
                        last,
                        &format!("overlay health: endpoint {} could not be reopened: {e:#}", desired.dev),
                    );
                }
            }
        }
        Decision::Repair(repairs) => {
            if !repairs.conflicts.is_empty() {
                report(
                    shared,
                    last,
                    &format!(
                        "overlay health: foreign owner overlaps {}'s {}; refusing to overwrite it",
                        desired.dev,
                        repairs.conflicts.join(", ")
                    ),
                );
            }
            let mut restored = Vec::new();
            let mut failures = Vec::new();
            for cidr in &repairs.addresses {
                match backend.add_address(cidr, &desired.dev).await {
                    Ok(()) => restored.push(format!("address {cidr}")),
                    Err(e) => failures.push(format!("address {cidr} on {}: {e:#}", desired.dev)),
                }
            }
            for prefix in &repairs.routes {
                match backend.add_route(prefix, &desired.dev).await {
                    Ok(()) => restored.push(format!("route {prefix}")),
                    Err(e) => failures.push(format!("route {prefix} on {}: {e:#}", desired.dev)),
                }
            }
            if repairs.registration {
                match backend.repair_registration(&desired.dev).await {
                    Ok(()) => restored.push("name registration".to_string()),
                    Err(e) => failures.push(format!("name registration: {e:#}")),
                }
            }
            if !restored.is_empty() {
                shared.log.say(&format!(
                    "  {} overlay health: restored {} on {}",
                    shared.log.paint(Tone::Ok, shared.log.glyph_ok()),
                    restored.join(", "),
                    desired.dev
                ));
            }
            if failures.is_empty() {
                *last = None;
            } else {
                report(
                    shared,
                    last,
                    &format!(
                        "overlay health: could not restore {}: {}",
                        desired.dev,
                        failures.join("; ")
                    ),
                );
            }
        }
    }
}

fn report(shared: &Signal, last: &mut Option<String>, line: &str) {
    if last.as_deref() == Some(line) {
        return;
    }
    shared.log.critical(line);
    *last = Some(line.to_string());
}

#[async_trait::async_trait]
impl Backend for super::L3 {
    fn desired(&self) -> Desired {
        let kernel = self.netstack.is_none();
        let dev = self.endpoint.name();
        let mut assets = Vec::new();
        if kernel {
            if let Some(id) = &self.identity {
                let v6 = id.addr();
                assets.push(Asset {
                    address: IpAddr::V6(v6),
                    address_cidr: format!("{v6}/128"),
                    prefix: filament_overlay::prefix_cidr(),
                    route_owned: true,
                });
                let v4 = id.addr_v4();
                assets.push(Asset {
                    address: IpAddr::V4(v4),
                    address_cidr: format!("{v4}/32"),
                    prefix: filament_overlay::prefix_v4_cidr(),
                    route_owned: true,
                });
            } else if let Some(address) = self.cidr.split('/').next().and_then(|a| a.parse::<IpAddr>().ok()) {
                assets.push(Asset {
                    address,
                    address_cidr: self.cidr.clone(),
                    prefix: self.cidr.clone(),
                    route_owned: false,
                });
            }
        }
        Desired { kernel, dev, index: self.endpoint.index(), assets, registration: kernel }
    }

    async fn observe(&self, desired: &Desired) -> Result<Observed> {
        let endpoint_live = self.endpoint_alive.load(Ordering::Relaxed)
            && self.netstack.as_ref().map_or(true, |ns| ns.poll_task_running());
        if !desired.kernel {
            return Ok(Observed {
                endpoint_live,
                device_present: true,
                assets: Vec::new(),
                registration_intact: Some(true),
            });
        }
        let dev = desired.dev.clone();
        let index = desired.index;
        let assets = desired.assets.clone();
        let inspected = tokio::task::spawn_blocking(move || -> Result<(bool, Vec<AssetState>)> {
            let mut device_present = true;
            let mut states = Vec::with_capacity(assets.len());
            for asset in &assets {
                let (present, address, route, conflict) =
                    observe::inspect(&dev, index, asset.address, &asset.prefix)?;
                device_present &= present;
                states.push(AssetState { address, route, conflict });
            }
            Ok((device_present, states))
        })
        .await
        .map_err(|e| anyhow::anyhow!("overlay inspect task failed: {e}"))?;
        let (device_present, assets) = inspected?;
        let needs_reopen = !endpoint_live || !device_present;
        let registration_intact = if !desired.registration {
            Some(true)
        } else if needs_reopen {
            None
        } else {
            match self.names_svc.registration_intact().await {
                Ok(intact) => Some(intact),
                Err(e) => {
                    self.log.debug(&format!(
                        "overlay health: name registration check on {} failed: {e:#}",
                        desired.dev
                    ));
                    None
                }
            }
        };
        Ok(Observed {
            endpoint_live,
            device_present,
            assets,
            registration_intact,
        })
    }

    async fn add_address(&self, cidr: &str, dev: &str) -> Result<()> {
        observe::still_ours(dev, self.endpoint.index())?;
        super::tun::add_addr_async(cidr, dev).await
    }

    async fn add_route(&self, prefix: &str, dev: &str) -> Result<()> {
        observe::still_ours(dev, self.endpoint.index())?;
        super::tun::add_route_async(prefix, dev).await
    }

    async fn repair_registration(&self, dev: &str) -> Result<()> {
        self.names_svc.repair_registration(dev).await
    }

    async fn reopen(&self) -> Result<()> {
        if self.netstack.is_some() {
            return Err(anyhow::anyhow!(
                "the userspace overlay endpoint cannot be reopened in place"
            ));
        }
        if let Some(reader) = self.reader.lock().await.take() {
            reader.abort();
            let _ = reader.await;
        }
        self.endpoint_alive.store(false, Ordering::Relaxed);
        self.endpoint.clear().await;
        let tun = super::open_kernel(
            &self.cidr,
            self.mtu,
            self.crypto,
            self.address_v4,
            self.v4_required,
            self.log.as_ref(),
        )
        .await?;
        self.endpoint.replace(tun).await;
        self.endpoint_alive.store(true, Ordering::Relaxed);
        self.start_reader().await;
        self.kernel_subnets.lock().await.clear();
        // Exit routes that belonged to the old endpoint's helper session went
        // with it (macOS): none is installed now, so the reconcile installs
        // afresh rather than believing the old ones still stand.
        if super::exit_route::Capture::here().ends_with_endpoint() {
            *self.exit_route_state.lock().await = None;
            *self.split_decided.lock().await = None;
        }
        self.sync_kernel_subnets().await;
        let dev = self.endpoint.name();
        if let Err(e) = self.names_svc.repair_registration(&dev).await {
            self.log.critical(&format!(
                "overlay health: could not repair name registration on {dev}: {e:#}"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::VecLog;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    struct FakeBackend {
        desired: Desired,
        observed: Mutex<Observed>,
        actions: Mutex<Vec<String>>,
        observes: AtomicUsize,
        active: AtomicUsize,
        max_active: AtomicUsize,
        reopened: AtomicUsize,
        hold: Mutex<Option<Arc<tokio::sync::Notify>>>,
        entered: Arc<tokio::sync::Notify>,
    }

    impl FakeBackend {
        fn new(desired: Desired, observed: Observed) -> Arc<Self> {
            Arc::new(Self {
                desired,
                observed: Mutex::new(observed),
                actions: Mutex::new(Vec::new()),
                observes: AtomicUsize::new(0),
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                reopened: AtomicUsize::new(0),
                hold: Mutex::new(None),
                entered: Arc::new(tokio::sync::Notify::new()),
            })
        }

        fn set_observed(&self, observed: Observed) {
            *self.observed.lock().unwrap() = observed;
        }

        fn actions(&self) -> Vec<String> {
            self.actions.lock().unwrap().clone()
        }

        fn push_action(&self, action: &str) {
            self.actions.lock().unwrap().push(action.to_string());
        }

        fn hold_next_observe(&self) -> Arc<tokio::sync::Notify> {
            let release = Arc::new(tokio::sync::Notify::new());
            *self.hold.lock().unwrap() = Some(Arc::clone(&release));
            release
        }
    }

    #[async_trait::async_trait]
    impl Backend for FakeBackend {
        fn desired(&self) -> Desired {
            self.desired.clone()
        }

        async fn observe(&self, _desired: &Desired) -> Result<Observed> {
            let n = self.active.fetch_add(1, Ordering::AcqRel) + 1;
            self.max_active.fetch_max(n, Ordering::AcqRel);
            self.observes.fetch_add(1, Ordering::AcqRel);
            let held = self.hold.lock().unwrap().take();
            if let Some(release) = held {
                self.entered.notify_one();
                release.notified().await;
            }
            let observed = self.observed.lock().unwrap().clone();
            self.active.fetch_sub(1, Ordering::AcqRel);
            Ok(observed)
        }

        async fn add_address(&self, cidr: &str, dev: &str) -> Result<()> {
            self.push_action(&format!("addr {cidr} {dev}"));
            Ok(())
        }

        async fn add_route(&self, prefix: &str, dev: &str) -> Result<()> {
            self.push_action(&format!("route {prefix} {dev}"));
            Ok(())
        }

        async fn repair_registration(&self, dev: &str) -> Result<()> {
            self.push_action(&format!("registration {dev}"));
            Ok(())
        }

        async fn reopen(&self) -> Result<()> {
            self.reopened.fetch_add(1, Ordering::AcqRel);
            self.push_action("reopen");
            Ok(())
        }
    }

    fn desired() -> Desired {
        Desired {
            kernel: true,
            dev: "tunlion0".into(),
            index: None,
            assets: vec![
                Asset {
                    address: "fdf1:1af7:c30d::9".parse().unwrap(),
                    address_cidr: "fdf1:1af7:c30d::9/128".into(),
                    prefix: "fdf1:1af7:c30d::/48".into(),
                    route_owned: true,
                },
                Asset {
                    address: "198.18.9.9".parse().unwrap(),
                    address_cidr: "198.18.9.9/32".into(),
                    prefix: "198.18.0.0/15".into(),
                    route_owned: true,
                },
            ],
            registration: true,
        }
    }

    fn healthy() -> Observed {
        Observed {
            endpoint_live: true,
            device_present: true,
            assets: vec![
                AssetState { address: true, route: true, conflict: false },
                AssetState { address: true, route: true, conflict: false },
            ],
            registration_intact: Some(true),
        }
    }

    fn start(backend: &Arc<FakeBackend>) -> (Health, Arc<VecLog>) {
        let log = Arc::new(VecLog::new());
        let (health, owner) = channel(log.clone());
        owner.spawn(Arc::downgrade(backend));
        (health, log)
    }

    #[tokio::test]
    async fn a_lost_address_is_restored_while_the_pump_is_still_alive() {
        let mut observed = healthy();
        observed.assets[0] = AssetState { address: false, route: false, conflict: false };
        let backend = FakeBackend::new(desired(), observed);
        let (health, _log) = start(&backend);
        health.check().await;
        assert_eq!(
            backend.actions(),
            vec![
                "addr fdf1:1af7:c30d::9/128 tunlion0".to_string(),
                "route fdf1:1af7:c30d::/48 tunlion0".to_string(),
            ],
            "an alive pump must not hide a lost address and its route"
        );
    }

    #[tokio::test]
    async fn a_lost_route_is_restored_while_the_pump_is_still_alive() {
        let mut observed = healthy();
        observed.assets[1].route = false;
        let backend = FakeBackend::new(desired(), observed);
        let (health, _log) = start(&backend);
        health.check().await;
        assert_eq!(backend.actions(), vec!["route 198.18.0.0/15 tunlion0".to_string()]);
    }

    #[tokio::test]
    async fn a_lost_registration_is_repaired_while_the_pump_is_still_alive() {
        let mut observed = healthy();
        observed.registration_intact = Some(false);
        let backend = FakeBackend::new(desired(), observed);
        let (health, _log) = start(&backend);
        health.check().await;
        assert_eq!(backend.actions(), vec!["registration tunlion0".to_string()]);
    }

    #[tokio::test]
    async fn a_foreign_conflict_is_reported_and_never_overwritten() {
        let mut observed = healthy();
        observed.assets[1].conflict = true;
        observed.assets[1].address = false;
        observed.assets[1].route = false;
        let backend = FakeBackend::new(desired(), observed);
        let (health, log) = start(&backend);
        health.check().await;
        assert!(
            backend.actions().is_empty(),
            "repair must not touch an overlaying foreign address or route: {:?}",
            backend.actions()
        );
        let lines: Vec<String> = log.take().into_iter().map(|(_, line)| line).collect();
        assert!(
            lines.iter().any(|line| line.contains("foreign") && line.contains("overwrite")),
            "conflict must be logged: {lines:?}"
        );
    }

    #[tokio::test]
    async fn a_dead_device_or_lost_reader_reopens_once() {
        let mut observed = healthy();
        observed.device_present = false;
        let backend = FakeBackend::new(desired(), observed);
        let (health, _log) = start(&backend);
        health.check().await;
        assert_eq!(backend.reopened.load(Ordering::Acquire), 1);
        assert_eq!(backend.actions(), vec!["reopen".to_string()]);

        let mut observed = healthy();
        observed.endpoint_live = false;
        backend.set_observed(observed);
        health.check().await;
        assert_eq!(backend.reopened.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn one_serialized_owner_coalesces_concurrent_requests() {
        let backend = FakeBackend::new(desired(), healthy());
        let release = backend.hold_next_observe();
        let (health, _log) = start(&backend);
        let first = {
            let health = health.clone();
            tokio::spawn(async move { health.check().await })
        };
        backend.entered.notified().await;
        let mut waiters = Vec::new();
        for _ in 0..8 {
            let health = health.clone();
            waiters.push(tokio::spawn(async move { health.check().await }));
        }
        while health.requests() < 9 {
            tokio::task::yield_now().await;
        }
        release.notify_one();
        first.await.unwrap();
        for w in waiters {
            w.await.unwrap();
        }
        assert_eq!(backend.observes.load(Ordering::Acquire), 2, "coalesced follow-up");
        assert_eq!(backend.max_active.load(Ordering::Acquire), 1, "one check at a time");
    }

    #[test]
    fn the_decision_is_one_pure_function_of_desired_and_observed() {
        let d = desired();
        assert_eq!(decide(&d, &healthy()), Decision::Consistent);

        let mut lost = healthy();
        lost.assets[0].route = false;
        lost.registration_intact = Some(false);
        assert_eq!(
            decide(&d, &lost),
            Decision::Repair(Repairs {
                addresses: Vec::new(),
                routes: vec!["fdf1:1af7:c30d::/48".into()],
                registration: true,
                conflicts: Vec::new(),
            })
        );

        let mut conflict = healthy();
        conflict.assets[0].conflict = true;
        assert_eq!(decide(&d, &conflict), Decision::Conflict);

        let mut dead = healthy();
        dead.device_present = false;
        assert_eq!(decide(&d, &dead), Decision::EndpointLost);
    }

    #[tokio::test]
    async fn a_dns_check_failure_never_gates_endpoint_or_asset_repair() {
        let mut observed = healthy();
        observed.registration_intact = None;
        observed.assets[0].address = false;
        observed.assets[0].route = false;
        let backend = FakeBackend::new(desired(), observed);
        let (health, _log) = start(&backend);
        health.check().await;
        assert_eq!(
            backend.actions(),
            vec![
                "addr fdf1:1af7:c30d::9/128 tunlion0".to_string(),
                "route fdf1:1af7:c30d::/48 tunlion0".to_string(),
            ],
            "an unknown DNS state must not block address or route repair"
        );

        let mut observed = healthy();
        observed.registration_intact = None;
        observed.device_present = false;
        backend.set_observed(observed);
        health.check().await;
        assert_eq!(backend.reopened.load(Ordering::Acquire), 1, "DNS failure must not block reopen");
    }

    #[tokio::test]
    async fn a_v4_conflict_never_blocks_v6_repair() {
        let mut observed = healthy();
        observed.assets[0].address = false;
        observed.assets[0].route = false;
        observed.assets[1] = AssetState { address: false, route: false, conflict: true };
        let backend = FakeBackend::new(desired(), observed);
        let (health, log) = start(&backend);
        health.check().await;
        assert_eq!(
            backend.actions(),
            vec![
                "addr fdf1:1af7:c30d::9/128 tunlion0".to_string(),
                "route fdf1:1af7:c30d::/48 tunlion0".to_string(),
            ],
            "a foreign v4 owner only blocks v4, never the v6 repair"
        );
        let lines: Vec<String> = log.take().into_iter().map(|(_, line)| line).collect();
        assert!(
            lines.iter().any(|line| line.contains("foreign") && line.contains("198.18.0.0/15")),
            "the v4 conflict is still reported: {lines:?}"
        );
    }
}
