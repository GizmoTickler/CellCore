use std::time::Duration;

use super::*;

// ---------------------------------------------------------------------------
// CLI Entrypoint (`cellctl firmware-flash ...` / `cellcored firmware-flash ...`)
// ---------------------------------------------------------------------------

fn print_cli_usage() {
    eprintln!(
        "\
Usage: cellctl firmware-flash <subcommand> [options]

Subcommands:
  status [--json]
  inspect <zip-or-dir> [--scope rootfs|baseband|full] [--allow-project-mismatch] [--allow-no-manifest] [--json]
  flash <zip-or-dir> [--scope rootfs|baseband|full] [--dry-run] [--yes] [--activate] [--reboot]
                     [--no-preserve-cellcore] [--no-verify] [--allow-project-mismatch] [--allow-no-manifest]
  switch [--slot a|b] [--reboot] --yes
  rollback [--reboot] --yes
  confirm"
    );
}

pub fn run_cli(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" => {
            let want_json = args.iter().any(|a| a == "--json");
            let st = probe_ab_status(AbJobProgress {
                phase: "idle".into(),
                ..Default::default()
            });
            if want_json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
                return 0;
            }
            println!(
                "supported={} total_mtds={} ab_bases={} active_slot={} inactive_slot={}",
                if st.supported { 1 } else { 0 },
                st.total_mtds,
                st.ab_base_count,
                st.active_slot.map(Slot::suffix).unwrap_or("unknown"),
                st.inactive_slot.map(Slot::suffix).unwrap_or("unknown"),
            );
            println!(
                "slot_a_unbootable={} slot_b_unbootable={} trial_boot={} tmp_avail_mib={}",
                st.slot_a_unbootable.map(|b| if b { "1" } else { "0" }).unwrap_or("unknown"),
                st.slot_b_unbootable.map(|b| if b { "1" } else { "0" }).unwrap_or("unknown"),
                st.trial_boot_active.map(|b| if b { "1" } else { "0" }).unwrap_or("unknown"),
                st.tmp_avail_mib.unwrap_or(0),
            );
            if let Some(proj) = st.project_name.as_deref() {
                println!(
                    "project_name={proj} project_rev={}",
                    st.project_rev.as_deref().unwrap_or("unknown")
                );
            }
            if let Some(rci) = &st.rci {
                println!(
                    "rci selected_set={:?} trial_boot_enable={:?} failed_attempts={:?}/{:?}",
                    rci.selected_set,
                    rci.trial_boot_enable,
                    rci.trial_boot_failed_attempts,
                    rci.trial_boot_max_attempts,
                );
            }
            if let Some(reason) = st.unsupported_reason.as_deref() {
                println!("reason={reason}");
            }
            if !st.last_state.status.is_empty() {
                println!(
                    "last_flash status={} target={} verified_on_boot={}",
                    st.last_state.status,
                    st.last_state.target_slot.map(Slot::suffix).unwrap_or("none"),
                    if st.last_state.verified_on_boot { 1 } else { 0 },
                );
            }
            0
        }
        "inspect" => run_cli_inspect(&args[1..]),
        "flash" => run_cli_flash(&args[1..]),
        "switch" => run_cli_switch(&args[1..], false),
        "rollback" => run_cli_switch(&args[1..], true),
        "confirm" => match confirm_current_slot() {
            Ok(st) => {
                println!("{}", st.message.unwrap_or_else(|| "slot confirmed".into()));
                0
            }
            Err(e) => {
                eprintln!("firmware-flash confirm: {e}");
                1
            }
        },
        _ => {
            print_cli_usage();
            2
        }
    }
}

fn run_cli_inspect(args: &[String]) -> i32 {
    let mut path_arg: Option<String> = None;
    let mut scope = FlashScope::Rootfs;
    let mut allow_pm = false;
    let mut allow_nm = false;
    let mut want_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scope" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--scope requires rootfs|baseband|full");
                    return 2;
                };
                let Some(sc) = FlashScope::parse(v) else {
                    eprintln!("invalid --scope '{v}'");
                    return 2;
                };
                scope = sc;
                i += 2;
            }
            "--allow-project-mismatch" => {
                allow_pm = true;
                i += 1;
            }
            "--allow-no-manifest" => {
                allow_nm = true;
                i += 1;
            }
            "--json" => {
                want_json = true;
                i += 1;
            }
            s if s.starts_with('-') => {
                eprintln!("unknown flag: {s}");
                return 2;
            }
            s => {
                path_arg = Some(s.to_string());
                i += 1;
            }
        }
    }
    let Some(raw) = path_arg else {
        print_cli_usage();
        return 2;
    };
    let source = match validate_source_path(&raw) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("firmware-flash inspect: {e}");
            return 1;
        }
    };
    match inspect_package(&source, scope, allow_pm, allow_nm) {
        Ok(rep) => {
            if want_json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "source={} ({}) active={} target={} scope={} project={} tmp_avail_mib={}",
                    rep.source_path,
                    rep.source_kind,
                    rep.plan.active_slot.suffix(),
                    rep.plan.target_slot.suffix(),
                    rep.plan.scope.as_str(),
                    rep.plan.project_name.as_deref().unwrap_or("unknown"),
                    rep.tmp_avail_mib.unwrap_or(0),
                );
                for p in &rep.plan.partitions {
                    println!(
                        "  mtd{:<2} {:<14} {:<6} size={:<10} mtd_max={:<10} md5={} file={}",
                        p.mtd_num,
                        p.target_partition,
                        if p.is_ubi { "ubi" } else { "raw" },
                        p.file_size.unwrap_or(0),
                        p.mtd_size,
                        p.expected_md5.as_deref().map(|m| &m[..8]).unwrap_or("MISSING"),
                        p.zip_relpath,
                    );
                }
                for w in &rep.plan.warnings {
                    println!("warning: {w}");
                }
            }
            0
        }
        Err(e) => {
            eprintln!("firmware-flash inspect: {e}");
            1
        }
    }
}

fn run_cli_flash(args: &[String]) -> i32 {
    let mut path_arg: Option<String> = None;
    let mut scope = FlashScope::Rootfs;
    let mut dry_run = false;
    let mut yes = false;
    let mut activate = false;
    let mut reboot = false;
    let mut preserve_cellcore = true;
    let mut verify_readback = true;
    let mut allow_pm = false;
    let mut allow_nm = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scope" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--scope requires rootfs|baseband|full");
                    return 2;
                };
                let Some(sc) = FlashScope::parse(v) else {
                    eprintln!("invalid --scope '{v}'");
                    return 2;
                };
                scope = sc;
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--yes" | "-y" => {
                yes = true;
                i += 1;
            }
            "--activate" => {
                activate = true;
                i += 1;
            }
            "--reboot" => {
                reboot = true;
                i += 1;
            }
            "--no-preserve-cellcore" => {
                preserve_cellcore = false;
                i += 1;
            }
            "--no-verify" => {
                verify_readback = false;
                i += 1;
            }
            "--allow-project-mismatch" => {
                allow_pm = true;
                i += 1;
            }
            "--allow-no-manifest" => {
                allow_nm = true;
                i += 1;
            }
            s if s.starts_with('-') => {
                eprintln!("unknown flag: {s}");
                return 2;
            }
            s => {
                path_arg = Some(s.to_string());
                i += 1;
            }
        }
    }
    let Some(raw) = path_arg else {
        print_cli_usage();
        return 2;
    };
    if !dry_run && !yes {
        eprintln!("Refusing to flash NAND without --yes (or pass --dry-run to verify without writing).");
        return 2;
    }
    if reboot && !activate {
        eprintln!("--reboot requires --activate.");
        return 2;
    }
    let source = match validate_source_path(&raw) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("firmware-flash: {e}");
            return 1;
        }
    };
    let report = match inspect_package(&source, scope, allow_pm, allow_nm) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("firmware-flash: {e}");
            return 1;
        }
    };
    let opts = FlashOptions {
        dry_run,
        preserve_cellcore,
        activate_slot: activate,
        reboot,
        verify_readback,
    };
    match execute_flash(&report.plan, &source, opts, |line, _, _, _| {
        println!("{line}");
    }) {
        Ok(st) => {
            println!("ok=1 status={}", st.status);
            if !dry_run && activate && reboot {
                let _ = run_tool_timeout("sync", &[], Duration::from_secs(10));
                let _ = run_tool_timeout("/sbin/reboot", &[], Duration::from_secs(10));
            }
            0
        }
        Err(e) => {
            eprintln!("firmware-flash failed: {e}");
            1
        }
    }
}

fn run_cli_switch(args: &[String], force_other: bool) -> i32 {
    let mut slot: Option<Slot> = None;
    let mut reboot = false;
    let mut yes = false;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--slot" if !force_other => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("--slot requires a or b");
                    return 2;
                };
                let Some(s) = Slot::parse(v) else {
                    eprintln!("invalid --slot '{v}'");
                    return 2;
                };
                slot = Some(s);
                i += 2;
            }
            "--reboot" => {
                reboot = true;
                i += 1;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--yes" | "-y" => {
                yes = true;
                i += 1;
            }
            other => {
                eprintln!("unknown flag: {other}");
                return 2;
            }
        }
    }
    if !yes {
        eprintln!("Refusing to switch active boot slot without --yes.");
        return 2;
    }
    match switch_slot(slot, reboot, force) {
        Ok(st) => {
            println!("{}", st.message.unwrap_or_else(|| "slot switched".into()));
            0
        }
        Err(e) => {
            eprintln!("firmware-flash switch: {e}");
            1
        }
    }
}
