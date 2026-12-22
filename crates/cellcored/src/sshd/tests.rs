use super::*;

#[test]
fn dropbear_stays_in_charge_of_what_we_do_not_do() {
    const K: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPOHVE8j7BrDMLvyHwrKu7UA/YscGD3iaVio4TYN8jsR";
    let sbx = crate::paths::TestSandbox::new("ssh_blockers");
    let cfg = DropbearCfg { password_auth: false, root_password_auth: false, ..Default::default() };
    let auth = "/etc/dropbear/authorized_keys";
    sbx.write(auth, format!("{K}\ncommand=\"x\" {K}\n"));
    sbx.write(DROPBEAR_INIT, "");
    assert_eq!(blockers(&cfg), Vec::<String>::new());
    let has = |cfg: &DropbearCfg, part: &str| {
        let b = blockers(cfg);
        assert!(b.iter().any(|b| b.contains(part)), "{part}: {b:?}");
    };
    has(&DropbearCfg { password_auth: true, ..cfg.clone() }, "password");
    has(&DropbearCfg { interface: "lan".into(), ..cfg.clone() }, "interface lan");
    sbx.write(auth, format!("{K}\nssh-rsa AAAAB3NzaC1yc2EAAAADAQAB me\n"));
    has(&cfg, "key type ssh-rsa");
    sbx.write(auth, format!("command=\"x\" {K}\n"));
    has(&cfg, "no key can open a shell");
}

#[test]
fn strangers_cannot_use_up_all_connections() {
    let u = Unknown::default();
    let host = |n: u8| IpAddr::from([10, 0, 0, n]);
    let held: Vec<Slot> = (0..MAX_UNKNOWN_PER_HOST).map(|_| Slot::take(&u, host(1)).unwrap()).collect();
    assert!(Slot::take(&u, host(1)).is_none(), "one host");
    let more: Vec<Slot> = (2..=7).map(|n| Slot::take(&u, host(n)).unwrap()).collect();
    assert!(Slot::take(&u, host(9)).is_none(), "all hosts");
    let own = Slot::take(&u, Ipv4Addr::LOCALHOST.into()).expect("the watchdog always gets in");
    // Gone, whether or not they ever logged in.
    drop((more, own));
    let mut one = held.into_iter().next().unwrap();
    assert!(u.lock().unwrap().is_empty() || u.lock().unwrap().len() == 1);
    one.logged_in();
    assert!(u.lock().unwrap().is_empty(), "a login frees its place");
    let again: Vec<_> = (0..MAX_UNKNOWN_PER_HOST).map(|_| Slot::take(&u, host(1)).unwrap()).collect();
    drop((one, again));
    assert!(u.lock().unwrap().is_empty());
}

/// The whole service for `scripts/tests/test-ssh.sh`, which talks to it with
/// real clients from a private mount namespace.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by scripts/tests/test-ssh.sh"]
async fn serve_for_script() {
    assert_eq!(std::env::var("CELLCORE_SSH_TEST").as_deref(), Ok("1"));
    if std::env::var_os("CELLCORE_SSH_WATCHDOG").is_some() {
        tokio::task::spawn_blocking(run_watchdog).await.unwrap();
    }
    let www = std::env::temp_dir();
    let auth = crate::auth::AuthStore::new(www.join("ssh-sessions"));
    spawn(AppState::for_tests(www, auth));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
    term.recv().await;
    stop(false).await;
    leave_running();
    // As the daemon does: sessions end with the process.
    std::process::exit(0);
}

/// The helper that `leave_running` starts from this same binary.
#[test]
#[ignore = "run by scripts/tests/test-ssh.sh"]
fn drain_keeps_a_writer_alive() {
    use std::os::fd::IntoRawFd;
    let (r, w) = std::io::pipe().unwrap();
    let fd = OwnedFd::from(r).into_raw_fd();
    let t = std::thread::spawn(move || run_drain(&[fd.to_string()]));
    let mut w = w;
    for _ in 0..100 {
        w.write_all(&[7; 8192]).unwrap();
    }
    drop(w);
    assert_eq!(t.join().unwrap(), 0);
}

#[test]
fn the_watchdog_steps_aside_for_a_new_version() {
    let sbx = crate::paths::TestSandbox::new("ssh_replaced");
    let f = sbx.root.join("cellcored");
    std::fs::write(&f, "old").unwrap();
    let mut r = Replaced::new(f.clone());
    assert!(!r.check() && !r.check(), "unchanged");
    std::fs::remove_file(&f).unwrap();
    assert!(!r.check() && !r.check(), "missing");
    std::fs::write(&f, "").unwrap();
    assert!(!r.check() && !r.check(), "empty");
    std::fs::write(&f, "ne").unwrap();
    assert!(!r.check(), "just appeared");
    std::fs::write(&f, "newer").unwrap();
    assert!(!r.check(), "still growing");
    assert!(r.check(), "complete");
}
