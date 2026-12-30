use super::*;

#[test]
fn stages_have_independent_denominators_and_waits_are_not_failures() {
    let mut sample = Sample::default();
    for (stage, outcome) in [
        (Stage::Primary, Outcome::Success),
        (Stage::Mfa, Outcome::Rejected),
        (Stage::Device, Outcome::Pending),
        (Stage::Device, Outcome::SlowDown),
        (Stage::Token, Outcome::Cancelled),
        (Stage::Token, Outcome::Unknown),
    ] {
        sample.record(stage, outcome);
    }
    assert_eq!(sample.stage(Stage::Primary).success_rate, Some(1.0));
    assert_eq!(sample.stage(Stage::Mfa).success_rate, Some(0.0));
    assert_eq!(sample.stage(Stage::Device).terminals, 0);
    assert_eq!(sample.stage(Stage::Token).success_rate, None);
    sample.record(Stage::Device, Outcome::Success);
    assert_eq!(sample.stage(Stage::Device).success_rate, Some(1.0));
    for o in [
        Outcome::Success,
        Outcome::Dependency,
        Outcome::RateLimited,
        Outcome::Expired,
        Outcome::Restricted,
    ] {
        sample.record(Stage::Token, o);
    }
    assert_eq!(sample.stage(Stage::Token).success_rate, Some(0.2));
}

#[test]
fn merge_histograms_before_computing_quantiles_and_exclude_old_minutes() {
    let mut a = Sample::default();
    let mut b = Sample::default();
    for _ in 0..96 {
        a.routes[0].observe(4.0, false);
    }
    for _ in 0..4 {
        b.routes[0].observe(999.0, true);
    }
    a.merge(&b);
    let row = a.routes[0].report(ROUTES[0]);
    assert_eq!((row.requests, row.errors), (100, 4));
    assert_eq!((row.p50, row.p95, row.p99), (5, 5, 1000));
    let mut ring = Window::default();
    for minute in 0..10000 {
        ring.sample(minute).record(Stage::Primary, Outcome::Success);
    }
    assert_eq!(ring.minutes.len(), WINDOW);
    assert_eq!(
        ring.total(9999).stage(Stage::Primary).terminals,
        WINDOW as u64
    );
    assert_eq!(
        ring.total(10000).stage(Stage::Primary).terminals,
        (WINDOW - 1) as u64
    );
    assert_eq!(ring.total(10015).stage(Stage::Primary).terminals, 0);
    assert!(route("/sso/social/unknown/callback").is_none());
    assert!(route("/api/oauth2/token?client_id=unknown").is_none());
    assert!(route("/sso/social/{provider}/callback").is_some());
}

#[tokio::test]
async fn cached_activity_drops_expired_minute_at_rollover() {
    let mut monitor = Monitor::new(
        "unit",
        &serde_json::from_value(serde_json::json!({"url":"redis://127.0.0.1:1"})).unwrap(),
    );
    monitor.shared = None;
    monitor
        .window()
        .sample(100 - WINDOW as i64)
        .record(Stage::Primary, Outcome::Success);
    let before = monitor.gauges.activity(&monitor, || 5998).await;
    assert_eq!(before.total.stage(Stage::Primary).success, 1);
    let cached = monitor.gauges.activity(&monitor, || 5999).await;
    assert_eq!(cached.at, 5998);
    let after = monitor.gauges.activity(&monitor, || 6000).await;
    assert_eq!(after.at, 6000);
    assert_eq!(after.total.stage(Stage::Primary).success_rate, None);
}

#[test]
fn invalid_peer_counters_mark_partial_without_polluting_live_results() {
    use pero_cache_redis::CacheCommandValue as Value;
    let monitor = Monitor::new(
        "unit",
        &serde_json::from_value(serde_json::json!({"url":"redis://127.0.0.1:1"})).unwrap(),
    );
    let mut window = Window::default();
    window.sample(100).record(Stage::Primary, Outcome::Success);
    let mut counters = Sample::default();
    counters.outcomes[0][0] = u64::MAX;
    let mut histogram = Sample::default();
    histogram.routes[0].buckets[0] = u64::MAX;
    let mut errors = Sample::default();
    errors.routes[0].errors = 1;
    for sample in [counters, histogram, errors] {
        let payload =
            serde_json::json!({"at":6000, "started":6000, "sealed":false, "sample":sample});
        let rows = vec![Value::Array(vec![
            Value::Bulk(Uuid::now_v7().to_string().into_bytes()),
            Value::Bulk(serde_json::to_vec(&payload).unwrap()),
        ])];
        let result = monitor.combine(cluster::Local::capture(&window, 6000), Ok(rows));
        assert!(result.stale);
        assert_eq!(result.instances, 1);
        assert_eq!(result.total.stage(Stage::Primary).success, 1);
    }
}

#[test]
fn peer_coverage_is_independent_of_local_heartbeats() {
    use pero_cache_redis::CacheCommandValue as Value;
    let boundary = 100 * 60;
    let monitor = Monitor::new(
        "unit",
        &serde_json::from_value(serde_json::json!({"url":"redis://127.0.0.1:1"})).unwrap(),
    );
    let boot = Uuid::now_v7();
    let report = |elapsed: i64, started: i64, samples: &[(i64, Option<bool>)]| {
        let mut rows: Vec<_> = (0..WINDOW).map(|_| Value::Array(Vec::new())).collect();
        for &(at, sealed) in samples {
            let mut payload =
                serde_json::json!({"at":at, "started":started, "sample":Sample::default()});
            if let Some(flag) = sealed {
                payload["sealed"] = flag.into();
            }
            rows[(100 - at / 60) as usize] = Value::Array(vec![
                Value::Bulk(boot.to_string().into_bytes()),
                Value::Bulk(serde_json::to_vec(&payload).unwrap()),
            ]);
        }
        let mut window = Window::default();
        for m in (101 - WINDOW as i64)..100 {
            window.sample(m);
        }
        let local = cluster::Local::capture(&window, boundary + elapsed);
        monitor.combine(local, Ok(rows))
    };
    let previous = boundary - 60;
    // The local read and a healthy previous heartbeat cover the tick before the
    // next 15-second publish. A read must not create a bucket to achieve this.
    let tick = report(1, previous, &[(boundary - 12, Some(false))]);
    assert!(!tick.stale);
    assert_eq!(tick.missing, 0);
    let current = (boundary + 40, Some(false));
    let sealed = (boundary - 1, Some(true));
    assert!(!report(46, previous, &[sealed, current]).stale);
    // An explicit seal contradicting its timestamp is invalid even during grace.
    for (started, at) in [
        (previous, boundary - 2),
        (-1, boundary - 1),
        (boundary, boundary + 59),
    ] {
        let invalid = report(1, started, &[(at, Some(true))]);
        assert!(invalid.stale);
        assert_eq!(invalid.instances, 1);
    }
    assert!(report(46, previous, &[(boundary - 2, Some(true)), current]).stale);
    assert!(report(46, previous, &[(boundary - 1, Some(false)), current]).stale);
    assert!(report(46, previous, &[(previous + 10, None), current]).stale);
    assert!(report(46, previous, &[(boundary - 1, None), current]).stale);
    assert!(report(46, previous - 60, &[sealed, current]).stale);
    assert!(!report(46, boundary + 30, &[current]).stale);
    let full: Vec<_> = (1..WINDOW)
        .map(|n| (boundary - 1 - (n as i64 - 1) * 60, Some(true)))
        .chain([current])
        .collect();
    assert!(!report(46, 0, &full).stale);
}

#[tokio::test]
#[ignore = "requires dedicated Redis"]
async fn overflow_marks_partial_and_preserves_existing_publishers() {
    let url = std::env::var("PERO_TEST_REDIS_URL").unwrap();
    assert_eq!(url::Url::parse(&url).unwrap().host_str(), Some("127.0.0.1"));
    let config = serde_json::from_value(serde_json::json!({"url":url})).unwrap();
    let mut publisher = Monitor::new(&Uuid::now_v7().to_string(), &config);
    // Freeze the minute so this cannot straddle two independent capacity limits.
    let stamp = 6000;
    publisher.started = stamp;
    let first = publisher.boot;
    let mut sample = Sample::default();
    sample.record(Stage::Token, Outcome::Success);
    let key = format!("pero:operations:v1:{{{}}}:100", publisher.namespace);
    use pero_cache_redis::CommandArg;
    let store = publisher.shared.as_ref().unwrap();
    let malformed = Uuid::now_v7().to_string();
    let payload = serde_json::json!({"at": stamp, "started": stamp,"sample":sample});
    // Oversized but valid JSON must be skipped before deserialization.
    let oversized = format!("{payload}{}", " ".repeat(8192));
    store
        .command(
            "HSET",
            &[
                CommandArg::str(&key),
                CommandArg::str(&malformed),
                CommandArg::str(&oversized),
            ],
        )
        .await
        .unwrap();
    let partial = publisher.aggregate_at(|| stamp).await;
    assert!(partial.shared && partial.stale);
    assert_eq!(partial.total.stage(Stage::Token).success, 0);
    store
        .command(
            "HDEL",
            &[CommandArg::str(&key), CommandArg::str(&malformed)],
        )
        .await
        .unwrap();
    for _ in 0..16 {
        publisher
            .publish(stamp, vec![(stamp / 60, sample.clone())])
            .await
            .unwrap();
        publisher.boot = Uuid::now_v7();
    }
    let before = publisher.aggregate_at(|| stamp).await;
    assert!(before.shared && !before.stale);
    assert_eq!(before.total.stage(Stage::Token).success, 16);
    assert!(
        publisher
            .publish(stamp, vec![(stamp / 60, sample.clone())])
            .await
            .is_err()
    );
    publisher.boot = first;
    sample.record(Stage::Token, Outcome::Rejected);
    publisher
        .publish(stamp, vec![(stamp / 60, sample)])
        .await
        .unwrap();
    publisher.boot = Uuid::now_v7();
    let after = publisher.aggregate_at(|| stamp).await;
    assert!(after.shared && after.stale);
    assert_eq!(after.instances, 17); // 16 stored cycles plus this reader
    let stage = after.total.stage(Stage::Token);
    assert_eq!((stage.success, stage.rejected), (16, 1));
    // A malformed hash must not bypass the 16-publisher merge bound.
    store
        .command(
            "HSET",
            &[CommandArg::str(&key), CommandArg::str("extra"), 1i64.into()],
        )
        .await
        .unwrap();
    let invalid = publisher.aggregate_at(|| stamp).await;
    assert!(invalid.shared && invalid.stale);
    assert_eq!(invalid.instances, 1);
}

#[tokio::test]
#[ignore = "requires dedicated Redis"]
async fn instance_restart_does_not_duplicate_a_republished_minute() {
    let url = std::env::var("PERO_TEST_REDIS_URL").unwrap();
    assert_eq!(url::Url::parse(&url).unwrap().host_str(), Some("127.0.0.1"));
    let config = serde_json::from_value(serde_json::json!({"url":url})).unwrap();
    let issuer = uuid::Uuid::now_v7().to_string();
    let first = Monitor::new(&issuer, &config);
    let second = Monitor::new(&issuer, &config);
    first.record(Stage::Primary, Outcome::Rejected);
    first.flush().await.unwrap();
    first.flush().await.unwrap();
    second.record(Stage::Primary, Outcome::Success);
    second.flush().await.unwrap();
    let report = second.aggregate().await;
    assert!(report.shared);
    assert_eq!(report.instances, 2);
    assert_eq!(report.total.stage(Stage::Primary).terminals, 2);
    assert_eq!(report.total.stage(Stage::Primary).success_rate, Some(0.5));
    let offline = Monitor::new(
        &issuer,
        &serde_json::from_value(serde_json::json!({"url":"redis://127.0.0.1:1"})).unwrap(),
    );
    offline.record(Stage::Token, Outcome::Dependency);
    let local = offline.aggregate().await;
    assert!(!local.shared);
    assert_eq!(local.total.stage(Stage::Token).terminals, 1);
}

#[test]
fn client_diagnostics_are_bounded_local_and_age_out() {
    let mut ring = Window::default();
    let client = Uuid::now_v7();
    let sample = ring.sample(5);
    sample.client(client, Outcome::Success);
    sample.client(client, Outcome::Pending);
    assert!(
        !serde_json::to_string(sample)
            .unwrap()
            .contains(&client.to_string())
    );
    for _ in 0..256 {
        sample.client(Uuid::now_v7(), Outcome::Rejected);
    }
    assert_eq!(sample.clients.len(), 256);
    assert!(ring.client(Uuid::now_v7(), 6).is_none());
    let report = ring.client(client, 6).unwrap();
    assert_eq!(
        (report.terminals, report.success, report.pending),
        (1, 1, 1)
    );
    assert_eq!(ring.client(client, 20).unwrap().terminals, 0);
}
