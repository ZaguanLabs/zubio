use super::*;
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn policy(entries: u32, bytes: u64) -> TlsSessions {
    TlsSessions {
        entries,
        bytes,
        lifetime_seconds: 10,
    }
}

#[test]
fn hard_expiry_is_not_extended_by_reads_or_replacement_and_debug_is_redacted() -> Result {
    let pool = Pool::new(policy(8, 32768));
    let store = pool.store()?;
    let now = Instant::now();
    assert!(store.put_at(
        b"private-session-id".to_vec(),
        b"private-session-secret".to_vec(),
        now
    ));
    assert!(
        store
            .read_at(b"private-session-id", false, now + Duration::from_secs(9))
            .is_some()
    );
    assert!(store.put_at(
        b"private-session-id".to_vec(),
        b"replacement".to_vec(),
        now + Duration::from_secs(9)
    ));
    assert_eq!(
        store.read_at(b"private-session-id", false, now + Duration::from_secs(9)),
        Some(b"replacement".to_vec())
    );
    assert!(
        store
            .read_at(b"private-session-id", false, now + Duration::from_secs(10))
            .is_none()
    );
    assert_eq!(pool.snapshot().entries, 0);
    assert_eq!(pool.snapshot().charged_bytes, 0);
    assert_eq!(format!("{store:?}"), "TlsSessionStore([redacted])");
    assert!(!serde_json::to_string(&pool.snapshot())?.contains("private-session"));
    Ok(())
}

#[test]
fn global_entry_and_byte_budgets_span_cohorts_and_generation_namespaces() -> Result {
    let pool = Pool::new(policy(3, 4096));
    let one = pool.store()?;
    let two = pool.store()?;
    let now = Instant::now();
    for i in 0..30 {
        let store = if i % 2 == 0 { &one } else { &two };
        assert!(store.put_at(
            vec![i],
            vec![i; 16],
            now + Duration::from_nanos(u64::from(i))
        ));
        let s = pool.snapshot();
        assert!(s.entries <= 3 && s.charged_bytes <= 4096);
    }
    assert!(one.get(&[28]).is_some());
    assert!(two.get(&[29]).is_some());
    assert!(one.get(&[29]).is_none());
    assert!(two.get(&[28]).is_none());
    drop(one);
    assert!(pool.snapshot().entries <= 2);
    drop(two);
    assert_eq!(pool.snapshot().entries, 0);
    assert_eq!(pool.snapshot().charged_bytes, 0);
    let one = pool.store()?;
    let two = pool.store()?;
    assert!(one.put(vec![1], vec![1; 2000]));
    assert!(two.put(vec![2], vec![2; 2000]));
    assert_eq!(pool.snapshot().entries, 1);
    assert!(pool.snapshot().charged_bytes <= 4096);
    assert!(one.get(&[1]).is_none());
    assert!(two.get(&[2]).is_some());
    Ok(())
}

#[test]
fn take_is_atomic_under_parallel_replay_and_reservations_are_released() -> Result {
    let pool = Pool::new(policy(8, 32768));
    let store = pool.store()?;
    assert!(store.put(vec![1], vec![7; 32]));
    let barrier = Arc::new(std::sync::Barrier::new(17));
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store.take(&[1]).is_some()
            })
        })
        .collect();
    barrier.wait();
    let results = handles
        .into_iter()
        .map(|h| {
            h.join()
                .map_err(|_| io::Error::other("replay fixture thread failed"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    assert_eq!(results.into_iter().map(usize::from).sum::<usize>(), 1);
    assert_eq!(pool.snapshot().entries, 0);
    assert_eq!(pool.snapshot().charged_bytes, 0);
    Ok(())
}

#[test]
fn bounded_input_rejection_disabled_storage_and_poison_fail_closed() -> Result {
    let pool = Pool::new(policy(8, 32768));
    let store = pool.store()?;
    for (key, value) in [
        (vec![], vec![1]),
        (vec![0; MAX_KEY + 1], vec![1]),
        (vec![1], vec![]),
        (vec![1], vec![0; MAX_VALUE + 1]),
    ] {
        assert!(!store.put(key, value));
    }
    assert!(store.put(vec![1], vec![1]));
    assert!(!store.put(vec![1], vec![0; MAX_VALUE + 1]));
    assert!(store.get(&[1]).is_none());
    let disabled = Pool::new(policy(0, 0)).store()?;
    assert!(!disabled.can_cache());
    assert!(!disabled.put(vec![1], vec![1]));
    let p = pool.clone();
    let _ = std::thread::spawn(move || {
        let _guard = p.inner.lock().unwrap_or_else(|e| e.into_inner());
        panic!("owned poison control");
    })
    .join();
    assert!(!pool.snapshot().healthy);
    assert!(!store.put(vec![1], vec![1]));
    assert!(store.get(&[1]).is_none());
    assert!(store.take(&[1]).is_none());
    assert!(!store.can_cache());
    Ok(())
}

#[test]
fn insertion_work_is_bounded_and_expired_tail_never_resumes() -> Result {
    let pool = Pool::new(policy(128, 128 * 2048));
    let store = pool.store()?;
    let now = Instant::now();
    for i in 0..100u8 {
        assert!(store.put_at(vec![i], vec![i], now));
    }
    assert!(
        store
            .read_at(&[99], false, now + Duration::from_secs(10))
            .is_none()
    );
    assert_eq!(pool.snapshot().entries, 91); // eight cleanup entries and the exact expired lookup
    let before = pool.snapshot().entries;
    assert!(store.put_at(vec![101], vec![1], now + Duration::from_secs(10)));
    assert_eq!(pool.snapshot().entries, before - 8 + 1);
    drop(store);
    assert_eq!(pool.snapshot().entries, 0);
    assert_eq!(pool.snapshot().charged_bytes, 0);
    Ok(())
}

#[test]
fn global_quota_holds_during_parallel_insertion_and_replacement() -> Result {
    let pool = Pool::new(policy(16, 32768));
    let stores: Vec<_> = (0..8).map(|_| pool.store()).collect::<io::Result<_>>()?;
    std::thread::scope(|scope| {
        for store in &stores {
            let pool = pool.clone();
            scope.spawn(move || {
                for n in 0..200u16 {
                    let _ = store.put(n.to_be_bytes().to_vec(), vec![7; 128]);
                    let stats = pool.snapshot();
                    assert!(stats.entries <= 16 && stats.charged_bytes <= 32768);
                }
            });
        }
    });
    drop(stores);
    assert_eq!(pool.snapshot().entries, 0);
    assert_eq!(pool.snapshot().charged_bytes, 0);
    Ok(())
}

#[test]
fn maintenance_cleans_idle_expired_secrets_in_bounded_slices() -> Result {
    let pool = Pool::new(policy(512, 1024 * 1024));
    let store = pool.store()?;
    let past = Instant::now()
        .checked_sub(Duration::from_secs(20))
        .ok_or("test clock range")?;
    for n in 0..300u16 {
        assert!(store.put_at(n.to_be_bytes().to_vec(), vec![1], past));
    }
    assert_eq!(pool.snapshot().entries, 300);
    pool.sweep();
    assert_eq!(pool.snapshot().entries, 44);
    pool.sweep();
    assert_eq!(pool.snapshot().entries, 0);
    assert_eq!(pool.snapshot().charged_bytes, 0);
    Ok(())
}

#[test]
fn disabled_stateless_tickets_cannot_bypass_cache_lifetime() {
    let tickets = NoTickets;
    assert!(!tickets.enabled());
    assert_eq!(tickets.lifetime(), 0);
    assert!(tickets.encrypt(b"fixture").is_none());
    assert!(tickets.decrypt(b"fixture").is_none());
}
