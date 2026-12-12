use std::{
    collections::{HashMap, HashSet},
    ffi::CString,
    fs,
    os::unix::ffi::OsStrExt,
};

use md5::Digest as _;

use super::*;

    const PROC_MTD_R01A04_SINGLE_SLOT: &str = r#"dev:    size   erasesize  name
mtd0: 00140000 00040000 "sbl"
mtd1: 00140000 00040000 "mibib"
mtd2: 00600000 00040000 "efs2"
mtd33: 03c00000 00040000 "boot"
mtd34: 07800000 00040000 "modem"
mtd35: 07380000 00040000 "system"
mtd36: 11200000 00040000 "usrdata"
"#;

    const SAMPLE_RAWPROGRAM_XML: &str = r#"<?xml version="1.0" ?>
<data>
  <erase c_project_name="RM551EGL00AAA_VA" label="mibib" />
  <program filename="..\sbl1.mbn" label="sbl" num_partition_sectors="320" />
  <program filename="..\sbl1.mbn" label="sbl_b" num_partition_sectors="320" />
  <program filename="..\xbl_config.elf" label="xbl_config" num_partition_sectors="64" />
  <program filename="..\xbl_ramdump.elf" label="xbl_ramdump" num_partition_sectors="64" />
  <program filename="..\abl.elf" label="abl" num_partition_sectors="128" />
  <program filename="..\uefi.elf" label="uefi" num_partition_sectors="512" />
  <program filename="..\tz.mbn" label="tz" num_partition_sectors="256" />
  <program filename="..\devcfg.mbn" label="tz_devcfg" num_partition_sectors="32" />
  <program filename="..\cmnlib64.mbn" label="cmnlib64" num_partition_sectors="128" />
  <program filename="..\km41.mbn" label="keymaster" num_partition_sectors="128" />
  <program filename="..\apdp.mbn" label="apdp" num_partition_sectors="16" />
  <program filename="..\multi_image.mbn" label="multi_oem" num_partition_sectors="16" />
  <program filename="..\multi_image_qti.mbn" label="multi_qti" num_partition_sectors="16" />
  <program filename="..\aop.mbn" label="aop" num_partition_sectors="64" />
  <program filename="..\aop_devcfg.mbn" label="aop_devcfg" num_partition_sectors="16" />
  <program filename="..\qhee.mbn" label="qhee" num_partition_sectors="256" />
  <program filename="..\qupv3fw.elf" label="qupfw" num_partition_sectors="16" />
  <program filename="..\shrm.elf" label="shrm" num_partition_sectors="16" />
  <program filename="..\cpucp.elf" label="cpucpfw" num_partition_sectors="32" />
  <program filename="..\ipa_fws.elf" label="ipa_fw" num_partition_sectors="64" />
  <program filename="..\NON-HLOS.ubi" label="modem" num_partition_sectors="24000" />
  <program filename="..\NON-HLOS.ubi" label="modem_b" num_partition_sectors="24000" />
  <program filename="..\boot.img" label="boot" num_partition_sectors="15616" />
  <program filename="..\boot.img" label="boot_b" num_partition_sectors="15616" />
  <program filename="..\sysfs.ubi" label="system" num_partition_sectors="22000" />
  <program filename="..\sysfs.ubi" label="system_b" num_partition_sectors="22000" />
  <program filename="..\efs2.bin" label="efs2" num_partition_sectors="100" />
  <program filename="..\usrdata.ubi" label="usrdata" num_partition_sectors="1000" />
  <program filename="..\partition_nand.xml" label="mibib" num_partition_sectors="10" />
  <program filename="" label="misc" num_partition_sectors="10" />
</data>
"#;

    fn sample_md5s() -> HashMap<String, String> {
        let mut txt = String::new();
        for f in [
            "sbl1.mbn", "xbl_config.elf", "xbl_ramdump.elf", "abl.elf", "uefi.elf",
            "tz.mbn", "devcfg.mbn", "cmnlib64.mbn", "km41.mbn", "apdp.mbn",
            "multi_image.mbn", "multi_image_qti.mbn", "aop.mbn", "aop_devcfg.mbn",
            "qhee.mbn", "qupv3fw.elf", "shrm.elf", "cpucp.elf", "ipa_fws.elf",
            "NON-HLOS.ubi", "boot.img", "sysfs.ubi",
        ] {
            txt.push_str(&format!("FILE:\\update\\{f}:0123456789ABCDEF0123456789ABCDEF\r\n"));
        }
        parse_md5_txt(&txt)
    }

    #[test]
    fn parses_58_partition_r02_and_rejects_single_slot_r01() {
        let mtds = parse_proc_mtd(PROC_MTD_R02A02);
        assert_eq!(mtds.len(), 58);
        let layout = detect_ab_layout(&mtds).expect("58-part A/B layout");
        assert_eq!(layout.ab_bases.len(), 22);
        assert_eq!(layout.partitions["system"].num, 55);
        assert_eq!(layout.partitions["system_b"].num, 56);

        let legacy = parse_proc_mtd(PROC_MTD_R01A04_SINGLE_SLOT);
        let err = detect_ab_layout(&legacy).unwrap_err();
        assert!(err.contains("boot_b") && err.contains("R02A02+"), "{err}");
    }

    #[test]
    fn parses_windows_md5_txt_and_rawprogram_xml() {
        let md5s = parse_md5_txt(
            "\u{feff}FILE:\\update\\boot.img:C3B4C2CDD29892C1F9BF7A73F9A818F5\r\n\
             FILE:\\update\\NON-HLOS.ubi:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\
             FILE:\\update\\bad.bin:not-hex\r\n",
        );
        assert_eq!(
            md5s.get("update/boot.img").map(String::as_str),
            Some("c3b4c2cdd29892c1f9bf7a73f9a818f5")
        );
        assert_eq!(
            md5s.get("update/NON-HLOS.ubi").map(String::as_str),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert!(!md5s.contains_key("update/bad.bin"));

        let manifest = parse_rawprogram_xml(SAMPLE_RAWPROGRAM_XML).expect("rawprogram");
        assert_eq!(manifest.project_name.as_deref(), Some("RM551EGL00AAA_VA"));
        let boot = manifest.entries.iter().find(|e| e.base_label == "boot").unwrap();
        assert_eq!(boot.zip_relpath, "update/boot.img");
        assert!(!boot.is_ubi);
        let sys = manifest.entries.iter().find(|e| e.base_label == "system").unwrap();
        assert_eq!(sys.zip_relpath, "update/sysfs.ubi");
        assert!(sys.is_ubi);

        // Path traversal escaping above package root is rejected
        let evil = r#"<data><program filename="..\..\..\etc\shadow" label="boot" /></data>"#;
        let err = parse_rawprogram_xml(evil).unwrap_err();
        assert!(err.contains("escapes"), "{err}");

        let abs = r#"<data><program filename="/etc/passwd" label="boot" /></data>"#;
        assert!(parse_rawprogram_xml(abs).is_err());
    }

    #[test]
    fn build_flash_plan_enforces_inactive_slot_never_touch_and_ubi_attached() {
        let mtds = parse_proc_mtd(PROC_MTD_R02A02);
        let layout = detect_ab_layout(&mtds).unwrap();
        let manifest = parse_rawprogram_xml(SAMPLE_RAWPROGRAM_XML).unwrap();
        let md5s = sample_md5s();
        // Active slot A has system (55) and usrdata (57) attached
        let mut attached = HashSet::from([55u32, 57u32]);

        // Rootfs from Slot A -> flashes boot_b (52), system_b (56)
        let plan_a_root = build_flash_plan(
            &layout, Slot::A, FlashScope::Rootfs, &manifest, &md5s, &attached,
            false, Some("RM551EGL00AAA_VA"), Some("R02A02"), false,
        ).unwrap();
        assert_eq!(plan_a_root.target_slot, Slot::B);
        let names: Vec<&str> = plan_a_root.partitions.iter().map(|p| p.target_partition.as_str()).collect();
        assert_eq!(names, vec!["boot_b", "system_b"]);

        // Full from Slot A -> all 22 _b partitions, sbl_b LAST, ZERO NEVER-TOUCH or active-slot parts
        let plan_a_full = build_flash_plan(
            &layout, Slot::A, FlashScope::Full, &manifest, &md5s, &attached,
            false, Some("RM551EGL00AAA_VA"), None, false,
        ).unwrap();
        assert_eq!(plan_a_full.partitions.len(), 22);
        assert_eq!(plan_a_full.partitions.first().unwrap().target_partition, "boot_b");
        assert_eq!(plan_a_full.partitions.last().unwrap().target_partition, "sbl_b");
        for p in &plan_a_full.partitions {
            assert!(p.target_partition.ends_with("_b"), "{}", p.target_partition);
            assert!(!is_never_touch_partition(&p.target_partition));
            assert!(!is_never_touch_partition(&p.base_label));
        }

        // Baseband from Slot B -> 15 bare (Slot A) partitions, modem FIRST
        let attached_b = HashSet::from([56u32, 57u32]);
        let plan_b_bb = build_flash_plan(
            &layout, Slot::B, FlashScope::Baseband, &manifest, &md5s, &attached_b,
            false, Some("RM551EGL00AAA_VA"), None, false,
        ).unwrap();
        assert_eq!(plan_b_bb.target_slot, Slot::A);
        assert_eq!(plan_b_bb.partitions.len(), 15);
        assert_eq!(plan_b_bb.partitions.first().unwrap().target_partition, "modem");
        for p in &plan_b_bb.partitions {
            assert!(!p.target_partition.ends_with("_b"), "{}", p.target_partition);
        }

        // Project mismatch fails closed unless overridden
        assert!(build_flash_plan(
            &layout, Slot::A, FlashScope::Rootfs, &manifest, &md5s, &attached,
            false, Some("OTHER_PROJECT"), None, false,
        ).is_err());
        assert!(build_flash_plan(
            &layout, Slot::A, FlashScope::Rootfs, &manifest, &md5s, &attached,
            false, Some("OTHER_PROJECT"), None, true,
        ).is_ok());

        // Missing MD5 fails closed unless allow_no_manifest
        assert!(build_flash_plan(
            &layout, Slot::A, FlashScope::Rootfs, &manifest, &HashMap::new(), &attached,
            false, Some("RM551EGL00AAA_VA"), None, false,
        ).is_err());
        assert!(build_flash_plan(
            &layout, Slot::A, FlashScope::Rootfs, &manifest, &HashMap::new(), &attached,
            true, Some("RM551EGL00AAA_VA"), None, false,
        ).is_ok());

        // Attached target MTD (system_b = 56) is hard-blocked!
        attached.insert(56);
        let err = build_flash_plan(
            &layout, Slot::A, FlashScope::Rootfs, &manifest, &md5s, &attached,
            false, Some("RM551EGL00AAA_VA"), None, false,
        ).unwrap_err();
        assert!(err.contains("UBI-attached"), "{err}");
    }

    #[test]
    fn parses_cmdline_slot_and_rci_output() {
        assert_eq!(
            parse_cmdline_slot("console=ttyMSM0,115200 ubi.mtd=55 SLOT_SUFFIX=_a root=ubi0:rootfs"),
            Some(Slot::A)
        );
        assert_eq!(
            parse_cmdline_slot("ubi.mtd=56 SLOT_SUFFIX=_b quiet"),
            Some(Slot::B)
        );
        assert_eq!(parse_cmdline_slot("root=ubi0:rootfs"), None);

        let rci = parse_rci_output(
            "selected_set: 1\n\
             trial_boot_enable: 1\n\
             trial_boot_max_attempts: 3\n\
             trial_boot_failed_attempts: 0\n\
             image_set_to_boot: 1\n",
        );
        assert_eq!(rci.selected_set, Some(1));
        assert_eq!(rci.trial_boot_enable, Some(1));
        assert_eq!(rci.trial_boot_max_attempts, Some(3));
        assert_eq!(rci.trial_boot_failed_attempts, Some(0));
        assert_eq!(rci.image_set_to_boot, Some(1));
    }

    // Serialize unit tests that acquire the process-wide A/B OPERATION_LOCK.
    static TEST_OP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn end_to_end_dry_run_against_synthetic_firmware_dir() {
        let _op_guard = TEST_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let sbx = crate::paths::TestSandbox::new("fw-ab-dryrun");
        sbx.write("/proc/mtd", PROC_MTD_R02A02);
        sbx.write("/proc/cmdline", "ubi.mtd=55 SLOT_SUFFIX=_a root=ubi0:rootfs\n");
        sbx.write(
            "/etc/quectel-project-version",
            "Project Name: RM551EGL00AAA_VA\nProject Rev : RM551EGL00AAR02A02M8G_01.001\n",
        );
        sbx.write("/sys/class/ubi/ubi0/mtd_num", "55\n");
        sbx.write("/sys/class/ubi/ubi2/mtd_num", "57\n");
        sbx.write_exec(
            "/sbin/abctl",
            "#!/bin/sh\ncase \"$1\" in\n--boot_slot) echo _a ;;\n--get_unbootable) echo 0 ;;\n--get_trialboot_status) echo 0 ;;\n*) exit 0 ;;\nesac\n",
        );

        let fw_dir = sbx.root.join("pkg");
        let boot_bytes = b"ANDROID!synthetic-boot-image-data-for-test";
        let mut sys_bytes = b"UBI#".to_vec();
        sys_bytes.extend_from_slice(&[0x55u8; 4096]);
        let boot_md5 = hex::encode(md5::Md5::digest(boot_bytes));
        let sys_md5 = hex::encode(md5::Md5::digest(&sys_bytes));

        fs::create_dir_all(fw_dir.join("update/firehose")).unwrap();
        fs::write(fw_dir.join("update/boot.img"), boot_bytes).unwrap();
        fs::write(fw_dir.join("update/sysfs.ubi"), &sys_bytes).unwrap();
        fs::write(
            fw_dir.join("update/firehose/rawprogram_nand_p4K_b256K_update.xml"),
            r#"<?xml version="1.0" ?>
<data>
  <erase c_project_name="RM551EGL00AAA_VA" />
  <program filename="..\boot.img" label="boot" num_partition_sectors="100" />
  <program filename="..\sysfs.ubi" label="system" num_partition_sectors="200" />
  <program filename="..\efs2.bin" label="efs2" num_partition_sectors="50" />
</data>
"#,
        )
        .unwrap();
        fs::write(
            fw_dir.join("md5.txt"),
            format!(
                "FILE:\\update\\boot.img:{}\r\nFILE:\\update\\sysfs.ubi:{}\r\n",
                boot_md5.to_uppercase(),
                sys_md5.to_uppercase()
            ),
        )
        .unwrap();

        let report = inspect_package(&fw_dir, FlashScope::Rootfs, false, false).expect("inspect");
        assert_eq!(report.plan.active_slot, Slot::A);
        assert_eq!(report.plan.target_slot, Slot::B);
        assert_eq!(report.plan.partitions.len(), 2);
        assert_eq!(report.plan.partitions[0].target_partition, "boot_b");
        assert_eq!(report.plan.partitions[1].target_partition, "system_b");

        let mut seen = Vec::new();
        let st = execute_flash(
            &report.plan,
            &fw_dir,
            FlashOptions {
                dry_run: true,
                ..Default::default()
            },
            |line, _, _, _| seen.push(line.to_string()),
        )
        .expect("dry run");
        assert_eq!(st.status, "dry_run_ok");
        assert_eq!(st.partitions_flashed, vec!["boot_b", "system_b"]);
        assert!(seen.iter().any(|l| l.contains("DRY-RUN complete")));

        // Corrupt boot.img -> dry_run fails closed on MD5 mismatch
        fs::write(fw_dir.join("update/boot.img"), b"corrupted").unwrap();
        let err = execute_flash(
            &report.plan,
            &fw_dir,
            FlashOptions {
                dry_run: true,
                ..Default::default()
            },
            |_, _, _, _| {},
        )
        .unwrap_err();
        assert!(err.contains("MD5 mismatch"), "{err}");

        // Restore boot.img, corrupt UBI magic on sysfs.ubi (updating md5.txt to match) -> fails on UBI# magic!
        fs::write(fw_dir.join("update/boot.img"), boot_bytes).unwrap();
        let bad_ubi = b"NOPEnot-a-ubi-image";
        let bad_md5 = hex::encode(md5::Md5::digest(bad_ubi));
        fs::write(fw_dir.join("update/sysfs.ubi"), bad_ubi).unwrap();
        fs::write(
            fw_dir.join("md5.txt"),
            format!("FILE:\\update\\boot.img:{boot_md5}\r\nFILE:\\update\\sysfs.ubi:{bad_md5}\r\n"),
        )
        .unwrap();
        let report2 = inspect_package(&fw_dir, FlashScope::Rootfs, false, false).unwrap();
        let err2 = execute_flash(
            &report2.plan,
            &fw_dir,
            FlashOptions {
                dry_run: true,
                ..Default::default()
            },
            |_, _, _, _| {},
        )
        .unwrap_err();
        assert!(err2.contains("invalid UBI magic"), "{err2}");
    }

    #[test]
    fn switch_slot_refuses_dirty_target_slot_unless_forced() {
        let _op_guard = TEST_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let sbx = crate::paths::TestSandbox::new("fw-ab-dirty-slot");
        sbx.write("/proc/mtd", PROC_MTD_R02A02);
        sbx.write("/proc/cmdline", "ubi.mtd=55 SLOT_SUFFIX=_a root=ubi0:rootfs\n");
        sbx.write_exec(
            "/sbin/abctl",
            "#!/bin/sh\ncase \"$1\" in\n--boot_slot) echo _a ;;\n--get_unbootable) echo 0 ;;\n--set_active) exit 0 ;;\n*) exit 0 ;;\nesac\n",
        );

        for dirty_status in ["flashing_in_progress", "failed"] {
            save_persisted_state(&PersistedAbFlashState {
                status: dirty_status.into(),
                target_slot: Some(Slot::B),
                previous_slot: Some(Slot::A),
                partitions_flashed: vec!["boot_b".into()],
                message: Some("simulated partial failure".into()),
                ..Default::default()
            })
            .unwrap();

            let err = switch_slot(Some(Slot::B), false, false).unwrap_err();
            assert!(
                err.contains("dirty") && err.contains(dirty_status),
                "expected dirty-slot refusal for {dirty_status}, got: {err}"
            );
        }

        // Explicit force=true overrides the dirty-slot guard
        let forced = switch_slot(Some(Slot::B), false, true).expect("forced switch");
        assert_eq!(forced.status, "switched");
        assert_eq!(forced.target_slot, Some(Slot::B));
    }

    #[test]
    fn http_source_path_enforces_tmp_and_usrdata_confinement() {
        let sbx = crate::paths::TestSandbox::new("fw-ab-path-confine");
        sbx.write("/tmp/good.zip", "PK\x03\x04test");
        sbx.write("/usrdata/cache/good2.zip", "PK\x03\x04test");
        sbx.write("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n");

        // Regular files inside /tmp and /usrdata pass
        assert!(validate_http_source_path("/tmp/good.zip").is_ok());
        assert!(validate_http_source_path("/usrdata/cache/good2.zip").is_ok());

        // Paths outside /tmp and /usrdata are rejected
        assert!(validate_http_source_path("/etc/passwd").is_err());
        assert!(validate_http_source_path("/tmp/../etc/passwd").is_err());
        assert!(validate_http_source_path("relative/fw.zip").is_err());
        assert!(validate_http_source_path("/tmp").is_err());

        // Symlinks are rejected even when inside /tmp
        let sym_escape = sbx.root.join("tmp/escape.zip");
        std::os::unix::fs::symlink(sbx.root.join("etc/passwd"), &sym_escape).unwrap();
        assert!(validate_http_source_path("/tmp/escape.zip").is_err());

        let sym_local = sbx.root.join("tmp/alias.zip");
        std::os::unix::fs::symlink(sbx.root.join("tmp/good.zip"), &sym_local).unwrap();
        assert!(validate_http_source_path("/tmp/alias.zip").is_err());

        // FIFOs are rejected
        let fifo_path = sbx.root.join("tmp/pipe.zip");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(validate_http_source_path("/tmp/pipe.zip").is_err());
    }

    #[test]
    fn scans_staged_firmware_zips_and_detects_vendor_init_conflicts() {
        let sbx = crate::paths::TestSandbox::new("fw-ab-staged-scan");
        sbx.write("/tmp/older.zip", "PK\x03\x04older");
        sbx.write("/usrdata/cache/newer.zip", "PK\x03\x04newer-payload");
        sbx.write("/tmp/not-a-zip.txt", "ignore me");
        sbx.write("/tmp/.hidden.zip", "PK\x03\x04hidden");
        fs::create_dir_all(sbx.root.join("tmp/dir.zip")).unwrap();
        std::os::unix::fs::symlink(
            sbx.root.join("tmp/older.zip"),
            sbx.root.join("tmp/symlink.zip"),
        )
        .unwrap();

        // Set explicit mtimes so sorting is deterministic (newer.zip > older.zip)
        let older_p = CString::new(sbx.root.join("tmp/older.zip").as_os_str().as_bytes()).unwrap();
        let newer_p = CString::new(
            sbx.root
                .join("usrdata/cache/newer.zip")
                .as_os_str()
                .as_bytes(),
        )
        .unwrap();
        let old_tv = [
            libc::timeval { tv_sec: 1_700_000_100, tv_usec: 0 },
            libc::timeval { tv_sec: 1_700_000_100, tv_usec: 0 },
        ];
        let new_tv = [
            libc::timeval { tv_sec: 1_700_000_200, tv_usec: 0 },
            libc::timeval { tv_sec: 1_700_000_200, tv_usec: 0 },
        ];
        unsafe {
            libc::utimes(older_p.as_ptr(), old_tv.as_ptr());
            libc::utimes(newer_p.as_ptr(), new_tv.as_ptr());
        }

        let files = scan_staged_firmware_zips(1);
        assert_eq!(files.len(), 2, "{files:?}");
        assert_eq!(files[0].name, "newer.zip");
        assert_eq!(files[0].path, "/usrdata/cache/newer.zip");
        assert_eq!(files[1].name, "older.zip");
        assert_eq!(files[1].path, "/tmp/older.zip");

        // Filename sanitization
        assert_eq!(sanitize_upload_filename(None).unwrap(), "firmware-upload.zip");
        assert_eq!(
            sanitize_upload_filename(Some("RM551E_R02A02-test.zip")).unwrap(),
            "RM551E_R02A02-test.zip"
        );
        assert!(sanitize_upload_filename(Some("../evil.zip")).is_err());
        assert!(sanitize_upload_filename(Some("bad name.zip")).is_err());
        assert!(sanitize_upload_filename(Some("notzip.bin")).is_err());

        // Vendor init & proc detection
        sbx.write("/etc/rc.d/S90ab-updater", "");
        sbx.write("/etc/rc.d/S95mirror_copy", "");
        assert_eq!(detect_vendor_ab_init_enabled(), (true, true));
        sbx.write("/proc/4321/comm", "mirror_copy\n");
        let procs = detect_conflicting_vendor_ab_procs();
        assert_eq!(procs, vec!["mirror_copy (pid 4321)".to_string()]);
    }

    #[test]
    fn dynamic_proc_mtd_and_optional_abctl_capability() {
        let yocto_ab = r#"dev:    size   erasesize  name
mtd0: 00100000 00040000 "boot"
mtd1: 00100000 00040000 "boot_b"
mtd2: 04000000 00040000 "modem"
mtd3: 04000000 00040000 "modem_b"
mtd4: 05000000 00040000 "system"
mtd5: 05000000 00040000 "system_b"
mtd6: 00200000 00040000 "custom_dsp"
mtd7: 00200000 00040000 "custom_dsp_b"
mtd8: 00600000 00040000 "efs2"
mtd9: 00600000 00040000 "efs2_b"
"#;
        let mtds = parse_proc_mtd(yocto_ab);
        let bases = discover_dynamic_ab_bases(&mtds);
        // Dynamically includes custom_dsp while excluding NEVER_TOUCH efs2
        assert_eq!(bases, vec!["boot", "custom_dsp", "modem", "system"]);
        let layout = detect_ab_layout(&mtds).expect("dynamic Yocto A/B layout");
        assert_eq!(layout.ab_bases, bases);

        // Single-bank layout without /sbin/abctl never panics and reports ab_supported=false
        let sbx = crate::paths::TestSandbox::new("fw-ab-dynamic");
        sbx.write("/proc/mtd", PROC_MTD_R01A04_SINGLE_SLOT);
        let st = probe_ab_status(AbJobProgress::default());
        assert!(!st.ab_supported);
        assert!(!st.supported);
        assert!(!st.abctl_available);
        assert!(st.unsupported_reason.is_some());

        // Dual-slot MTD without /sbin/abctl cleanly sets ab_supported=false
        sbx.write("/proc/mtd", yocto_ab);
        let st2 = probe_ab_status(AbJobProgress::default());
        assert!(!st2.ab_supported);
        assert!(!st2.abctl_available);
        assert_eq!(st2.ab_base_count, 4);
    }
