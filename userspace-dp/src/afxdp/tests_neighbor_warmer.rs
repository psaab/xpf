use super::*;
use std::time::Duration;

fn active_rg(rg_id: i32) -> Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>> {
    let now_secs = monotonic_nanos() / 1_000_000_000;
    Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
        rg_id,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: now_secs,
            lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
        },
    )])))
}

fn warm_item_for(generation: u64, rg_id: i32, hop: Ipv4Addr) -> WarmItem {
    WarmItem {
        ifindex: 999,
        hop: IpAddr::V4(hop),
        iface_name: "xpf-test-nodev".to_string(),
        generation,
        rg_id,
    }
}

fn warm_item(generation: u64, rg_id: i32) -> WarmItem {
    warm_item_for(generation, rg_id, Ipv4Addr::new(203, 0, 113, 1))
}

fn spawn_loop_with_probe(
    rx: Receiver<WarmItem>,
    last_probed: Arc<Mutex<FastMap<(i32, IpAddr), u64>>>,
    warm_generation: Arc<AtomicU64>,
    rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    stop: Arc<AtomicBool>,
    probed: Arc<Mutex<Vec<(i32, IpAddr)>>>,
) -> std::thread::JoinHandle<()> {
    let dynamic_neighbors = Arc::new(super::sharded_neighbor::ShardedNeighborMap::default());
    std::thread::spawn(move || {
        neighbor_warmer_loop_with_probe(
            rx,
            last_probed,
            dynamic_neighbors,
            warm_generation,
            rg_runtime,
            stop,
            move |_iface, ifindex, hop| {
                probed.lock().unwrap().push((ifindex, hop));
                true
            },
        );
    })
}

fn spawn_loop(
    rx: Receiver<WarmItem>,
    last_probed: Arc<Mutex<FastMap<(i32, IpAddr), u64>>>,
    warm_generation: Arc<AtomicU64>,
    rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    let dynamic_neighbors = Arc::new(super::sharded_neighbor::ShardedNeighborMap::default());
    std::thread::spawn(move || {
        neighbor_warmer_loop(
            rx,
            last_probed,
            dynamic_neighbors,
            warm_generation,
            rg_runtime,
            stop,
        )
    })
}

fn wait_for<F: Fn() -> bool>(pred: F) -> bool {
    for _ in 0..200 {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

#[test]
fn warmer_processes_message_and_records_probe() {
    let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
    let last_probed = Arc::new(Mutex::new(FastMap::default()));
    let warm_generation = Arc::new(AtomicU64::new(7));
    let rg = active_rg(0);
    let stop = Arc::new(AtomicBool::new(false));
    let handle = spawn_loop(
        rx,
        last_probed.clone(),
        warm_generation.clone(),
        rg,
        stop.clone(),
    );

    tx.try_send(warm_item(7, 0)).expect("send");
    let key = (999, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
    assert!(
        wait_for(|| last_probed.lock().unwrap().contains_key(&key)),
        "warmer must record the probed key in last_probed_at",
    );
    stop.store(true, Ordering::Relaxed);
    drop(tx);
    handle.join().expect("warmer join");
}

#[test]
fn warmer_drops_stale_generation_items() {
    let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
    let last_probed = Arc::new(Mutex::new(FastMap::default()));
    let probed = Arc::new(Mutex::new(Vec::new()));
    let warm_generation = Arc::new(AtomicU64::new(10));
    let stop = Arc::new(AtomicBool::new(false));
    let handle = spawn_loop_with_probe(
        rx,
        last_probed.clone(),
        warm_generation,
        active_rg(0),
        stop.clone(),
        probed.clone(),
    );
    // #20524: stale item on DISTINCT key A, followed by current-gen barrier
    // on key B so deleting the generation gate causes key A to be probed.
    let ip_a = Ipv4Addr::new(203, 0, 113, 1);
    let ip_b = Ipv4Addr::new(203, 0, 113, 2);
    let key_a = (999, IpAddr::V4(ip_a));
    let key_b = (999, IpAddr::V4(ip_b));
    tx.try_send(warm_item_for(3, 0, ip_a)).expect("send stale");
    tx.try_send(warm_item_for(10, 0, ip_b))
        .expect("send current");
    assert!(wait_for(|| probed.lock().unwrap().contains(&key_b)));
    assert_eq!(*probed.lock().unwrap(), vec![key_b]);
    assert!(!last_probed.lock().unwrap().contains_key(&key_a));
    assert!(last_probed.lock().unwrap().contains_key(&key_b));
    stop.store(true, Ordering::Relaxed);
    drop(tx);
    handle.join().expect("warmer join");
}

#[test]
fn warmer_skips_inactive_rg_items() {
    let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
    let last_probed = Arc::new(Mutex::new(FastMap::default()));
    let warm_generation = Arc::new(AtomicU64::new(1));
    // RG runtime has RG 0 active, but the item targets RG 5 (absent).
    let rg = active_rg(0);
    let stop = Arc::new(AtomicBool::new(false));
    let handle = spawn_loop(
        rx,
        last_probed.clone(),
        warm_generation.clone(),
        rg,
        stop.clone(),
    );

    tx.try_send(warm_item(1, 5)).expect("send inactive-rg");
    // Give the worker time to process and discard it.
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        last_probed.lock().unwrap().is_empty(),
        "item for a non-forwarding-active RG must not be probed",
    );
    stop.store(true, Ordering::Relaxed);
    drop(tx);
    handle.join().expect("warmer join");
}

#[test]
fn warmer_exits_on_disconnect() {
    let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
    let last_probed = Arc::new(Mutex::new(FastMap::default()));
    let warm_generation = Arc::new(AtomicU64::new(0));
    let rg = active_rg(0);
    let stop = Arc::new(AtomicBool::new(false));
    let handle = spawn_loop(rx, last_probed, warm_generation, rg, stop);
    // Drop the sender WITHOUT setting stop: the recv_timeout must see
    // Disconnected and the loop must exit on its own.
    drop(tx);
    handle
        .join()
        .expect("warmer must exit cleanly on channel disconnect");
}

#[test]
fn warmer_per_key_rate_limit_coalesces() {
    let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
    let last_probed = Arc::new(Mutex::new(FastMap::default()));
    let probed = Arc::new(Mutex::new(Vec::new()));
    let warm_generation = Arc::new(AtomicU64::new(1));
    let stop = Arc::new(AtomicBool::new(false));
    let handle = spawn_loop_with_probe(
        rx,
        last_probed.clone(),
        warm_generation,
        active_rg(0),
        stop.clone(),
        probed.clone(),
    );
    // #20524: send key A twice within the 5 s window, then distinct barrier
    // key B so deleting the rate-limit gate makes key A fire twice.
    let ip_a = Ipv4Addr::new(203, 0, 113, 1);
    let ip_b = Ipv4Addr::new(203, 0, 113, 2);
    let key_a = (999, IpAddr::V4(ip_a));
    let key_b = (999, IpAddr::V4(ip_b));
    tx.try_send(warm_item_for(1, 0, ip_a)).expect("send 1");
    tx.try_send(warm_item_for(1, 0, ip_a)).expect("send 2");
    tx.try_send(warm_item_for(1, 0, ip_b))
        .expect("send barrier");
    assert!(wait_for(|| probed.lock().unwrap().contains(&key_b)));
    assert_eq!(*probed.lock().unwrap(), vec![key_a, key_b]);
    assert_eq!(last_probed.lock().unwrap().len(), 2);
    stop.store(true, Ordering::Relaxed);
    drop(tx);
    handle.join().expect("warmer join");
}
