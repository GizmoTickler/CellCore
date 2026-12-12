use std::collections::{HashMap, HashSet};

use super::{
    AbLayout, FlashPlan, FlashScope, MtdPartition,
    PlannedPartition, RawProgramEntry, RawProgramManifest, RciInfo, Slot,
    is_known_ab_base, is_never_touch_partition, write_order_rank,
};

// ---------------------------------------------------------------------------
// Pure Parsers & Planners (100% unit-testable without real MTD hardware)
// ---------------------------------------------------------------------------

/// Parse `/proc/mtd` lines (`mtd55: 07380000 00040000 "system"`).
pub fn parse_proc_mtd(content: &str) -> Vec<MtdPartition> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("mtd") else {
            continue;
        };
        let Some((num_str, tail)) = rest.split_once(':') else {
            continue;
        };
        let Ok(num) = num_str.trim().parse::<u32>() else {
            continue;
        };
        let Some(q1) = tail.find('"') else {
            continue;
        };
        let Some(q2_rel) = tail[q1 + 1..].find('"') else {
            continue;
        };
        let name = tail[q1 + 1..q1 + 1 + q2_rel].trim().to_string();
        if name.is_empty() {
            continue;
        }
        let mut nums = tail[..q1].split_whitespace();
        let (Some(size_hex), Some(erase_hex)) = (nums.next(), nums.next()) else {
            continue;
        };
        let (Ok(size), Ok(erasesize)) = (
            u64::from_str_radix(size_hex, 16),
            u64::from_str_radix(erase_hex, 16),
        ) else {
            continue;
        };
        out.push(MtdPartition {
            num,
            size,
            erasesize,
            name,
        });
    }
    out
}

/// Dynamically discover all `<base>` + `<base>_b` dual-slot partition pairs in `/proc/mtd`
/// (excluding any partition on `NEVER_TOUCH_PARTITIONS`). Works across OpenWrt, Yocto,
/// and custom vendor NAND layouts without hardcoding partition counts or indices.
pub fn discover_dynamic_ab_bases(mtds: &[MtdPartition]) -> Vec<String> {
    let names: HashSet<&str> = mtds.iter().map(|m| m.name.as_str()).collect();
    let mut bases: Vec<String> = mtds
        .iter()
        .filter_map(|m| {
            let base = m.name.strip_suffix("_b")?;
            if base.is_empty() || !names.contains(base) || is_never_touch_partition(base) {
                return None;
            }
            Some(base.to_string())
        })
        .collect();
    bases.sort();
    bases.dedup();
    bases
}

/// Verify dual-slot A/B MTD layout dynamically from `/proc/mtd`
/// (requires `boot`/`boot_b`, `system`/`system_b`, `modem`/`modem_b`).
pub fn detect_ab_layout(mtds: &[MtdPartition]) -> Result<AbLayout, String> {
    let mut partitions = HashMap::with_capacity(mtds.len());
    for m in mtds {
        partitions.insert(m.name.clone(), m.clone());
    }
    let required = ["boot", "boot_b", "system", "system_b", "modem", "modem_b"];
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|name| !partitions.contains_key(*name))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "Dual-slot A/B NAND layout not detected ({} MTD partitions, missing {}). Legacy single-slot firmware (e.g. R01A04) requires USB firehose upgrade to R02A02+ first.",
            mtds.len(),
            missing.join(", ")
        ));
    }
    let ab_bases = discover_dynamic_ab_bases(mtds);
    Ok(AbLayout {
        partitions,
        total_mtds: mtds.len(),
        ab_bases,
    })
}

/// Parse active slot from `/proc/cmdline` (`SLOT_SUFFIX=_a`, `systemd.setenv="SLOT_SUFFIX=_a"`, etc.).
pub fn parse_cmdline_slot(cmdline: &str) -> Option<Slot> {
    for tok in cmdline.split_whitespace() {
        let unwrapped = tok
            .strip_prefix("systemd.setenv=")
            .unwrap_or(tok)
            .trim_matches('"')
            .trim_matches('\'');
        if let Some(val) = unwrapped
            .strip_prefix("SLOT_SUFFIX=")
            .or_else(|| unwrapped.strip_prefix("slot_suffix="))
            .or_else(|| unwrapped.strip_prefix("androidboot.slot_suffix="))
            && let Some(slot) = Slot::parse(val.trim_matches('"').trim_matches('\''))
        {
            return Some(slot);
        }
    }
    None
}

/// Parse `/sbin/abctl --print_rci` output into structured fields.
pub fn parse_rci_output(stdout: &str) -> RciInfo {
    let mut info = RciInfo {
        raw: stdout.trim().to_string(),
        ..Default::default()
    };
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = if let Some((k, v)) = trimmed.split_once(':') {
            (k, v)
        } else if let Some((k, v)) = trimmed.split_once('=') {
            (k, v)
        } else {
            let mut parts = trimmed.split_whitespace();
            let Some(k) = parts.next() else { continue };
            let Some(v) = parts.next() else { continue };
            (k, v)
        };
        let leaf = k_raw.trim().rsplit('.').next().unwrap_or(k_raw.trim());
        let key: String = leaf
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let val_tok = v_raw.split_whitespace().next().unwrap_or("");
        let parsed = if let Some(hex_s) = val_tok.strip_prefix("0x").or_else(|| val_tok.strip_prefix("0X")) {
            u32::from_str_radix(hex_s, 16).ok()
        } else {
            val_tok.parse::<u32>().ok()
        };
        let Some(num) = parsed else { continue };
        match key.trim_matches('_') {
            "selected_set" => info.selected_set = Some(num),
            "trial_boot_enable" => info.trial_boot_enable = Some(num),
            "trial_boot_max_attempts" => info.trial_boot_max_attempts = Some(num),
            "trial_boot_failed_attempts" => info.trial_boot_failed_attempts = Some(num),
            "image_set_to_boot" => info.image_set_to_boot = Some(num),
            _ => {}
        }
    }
    info
}

/// Parse Quectel `md5.txt` (`FILE:\update\boot.img:C3B4...`, CRLF + Windows `\`).
pub fn parse_md5_txt(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        let Some(rest) = line.strip_prefix("FILE:") else {
            continue;
        };
        let Some((path_raw, hex_raw)) = rest.rsplit_once(':') else {
            continue;
        };
        let digest = hex_raw.trim().to_ascii_lowercase();
        if digest.len() != 32 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let norm = normalize_rel_path(path_raw);
        if !norm.is_empty() {
            map.insert(norm, digest);
        }
    }
    map
}

pub(super) fn normalize_rel_path(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_string()
}

/// Resolve a `rawprogram` `filename` relative to `update/firehose/`, rejecting any traversal
/// escaping outside the firmware package root.
pub(super) fn resolve_firehose_relpath(raw_filename: &str) -> Result<String, String> {
    let trimmed = raw_filename.trim();
    if trimmed.is_empty() {
        return Err("empty filename".into());
    }
    if trimmed.contains('\0') {
        return Err("filename contains NUL byte".into());
    }
    let slash = trimmed.replace('\\', "/");
    if slash.starts_with('/') || slash.contains(':') {
        return Err(format!("absolute or drive-qualified filename rejected: {trimmed}"));
    }
    let mut stack: Vec<&str> = vec!["update", "firehose"];
    for seg in slash.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(format!("path escapes firmware package root: {trimmed}"));
                }
            }
            part => stack.push(part),
        }
    }
    if stack.is_empty() {
        return Err(format!("filename resolves to package root: {trimmed}"));
    }
    Ok(stack.join("/"))
}

pub(super) fn xml_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let mut search = tag;
    while let Some(idx) = search.find(&needle) {
        let boundary_ok = idx == 0
            || search.as_bytes()[idx - 1].is_ascii_whitespace()
            || search.as_bytes()[idx - 1] == b'<';
        let after = &search[idx + needle.len()..];
        if boundary_ok {
            let end = after.find('"')?;
            return Some(&after[..end]);
        }
        search = after;
    }
    None
}

/// Parse `update/firehose/rawprogram_nand_p4K_b256K_update.xml`.
pub fn parse_rawprogram_xml(content: &str) -> Result<RawProgramManifest, String> {
    let mut project_name: Option<String> = None;
    let mut entries: Vec<RawProgramEntry> = Vec::new();
    let mut seen_bases: HashSet<String> = HashSet::new();

    let mut rest = content;
    while let Some(start) = rest.find('<') {
        let after_lt = &rest[start + 1..];
        let Some(end) = after_lt.find('>') else {
            break;
        };
        let tag = &after_lt[..end];
        rest = &after_lt[end + 1..];

        let tag_trim = tag.trim();
        if tag_trim.starts_with('!') || tag_trim.starts_with('?') || tag_trim.starts_with('/') {
            continue;
        }
        let tag_name = tag_trim.split_whitespace().next().unwrap_or("");
        if project_name.is_none()
            && let Some(pn) = xml_attr(tag_trim, "c_project_name")
        {
            let clean = pn.trim();
            if !clean.is_empty() {
                project_name = Some(clean.to_string());
            }
        }
        if tag_name != "program" {
            continue;
        }
        let Some(filename_raw) = xml_attr(tag_trim, "filename") else {
            continue;
        };
        if filename_raw.trim().is_empty() {
            continue;
        }
        let Some(label_raw) = xml_attr(tag_trim, "label") else {
            continue;
        };
        let label = label_raw.trim();
        if label.is_empty() {
            continue;
        }
        let zip_relpath = resolve_firehose_relpath(filename_raw)?;
        let base_label = label.strip_suffix("_b").unwrap_or(label).to_string();
        if !seen_bases.insert(base_label.clone()) {
            continue;
        }
        let num_partition_sectors = xml_attr(tag_trim, "num_partition_sectors")
            .and_then(|s| s.trim().parse::<u64>().ok());
        let is_ubi = zip_relpath.to_ascii_lowercase().ends_with(".ubi");
        entries.push(RawProgramEntry {
            base_label,
            zip_relpath,
            is_ubi,
            num_partition_sectors,
        });
    }

    if entries.is_empty() {
        return Err("rawprogram XML contained no flashable <program> entries".into());
    }
    Ok(RawProgramManifest {
        project_name,
        entries,
    })
}

pub fn parse_project_version_file(content: &str) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut rev = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            if key == "project name" {
                name = Some(val.to_string());
            } else if key == "project rev" {
                rev = Some(val.to_string());
            }
        }
    }
    (name, rev)
}

pub(super) fn lookup_md5(md5s: &HashMap<String, String>, relpath: &str) -> Option<String> {
    if let Some(v) = md5s.get(relpath) {
        return Some(v.clone());
    }
    let lower = relpath.to_ascii_lowercase();
    md5s.iter()
        .find(|(k, _)| k.to_ascii_lowercase() == lower)
        .map(|(_, v)| v.clone())
}

#[allow(clippy::too_many_arguments)]
pub fn build_flash_plan(
    layout: &AbLayout,
    active_slot: Slot,
    scope: FlashScope,
    manifest: &RawProgramManifest,
    md5s: &HashMap<String, String>,
    attached_mtds: &HashSet<u32>,
    allow_no_manifest: bool,
    current_project: Option<&str>,
    current_rev: Option<&str>,
    allow_project_mismatch: bool,
) -> Result<FlashPlan, String> {
    let target_slot = active_slot.other();
    if target_slot == active_slot {
        return Err("safety abort: target slot equals active slot".into());
    }

    let mut warnings = Vec::new();
    if let (Some(pkg_proj), Some(dev_proj)) = (manifest.project_name.as_deref(), current_project)
        && !pkg_proj.eq_ignore_ascii_case(dev_proj)
    {
        if !allow_project_mismatch {
            return Err(format!(
                "firmware project mismatch: package is '{pkg_proj}', device is '{dev_proj}' (pass allowProjectMismatch / --allow-project-mismatch to override)"
            ));
        }
        warnings.push(format!(
            "Project mismatch overridden: package '{pkg_proj}' vs device '{dev_proj}'"
        ));
    }

    let scope_bases = scope.allowed_bases();
    let mut planned = Vec::new();

    for entry in &manifest.entries {
        if is_never_touch_partition(&entry.base_label) {
            continue;
        }
        if !scope_bases.contains(&entry.base_label.as_str()) {
            continue;
        }
        if !is_known_ab_base(&entry.base_label) {
            return Err(format!(
                "safety abort: partition base '{}' is not in the 22-partition A/B allowlist",
                entry.base_label
            ));
        }

        let active_name = active_slot.partition_name(&entry.base_label);
        let target_name = target_slot.partition_name(&entry.base_label);
        if target_name == active_name {
            return Err(format!(
                "safety abort: target partition '{target_name}' matches active slot partition"
            ));
        }
        if is_never_touch_partition(&target_name) {
            return Err(format!(
                "safety abort: target partition '{target_name}' is on the NEVER-TOUCH denylist"
            ));
        }

        let mtd = layout.partitions.get(&target_name).ok_or_else(|| {
            format!(
                "target inactive partition '{target_name}' not found in /proc/mtd"
            )
        })?;

        if attached_mtds.contains(&mtd.num) {
            return Err(format!(
                "safety abort: target /dev/mtd{} ('{target_name}') is currently UBI-attached!",
                mtd.num
            ));
        }

        let expected_md5 = lookup_md5(md5s, &entry.zip_relpath);
        if expected_md5.is_none() {
            if !allow_no_manifest {
                return Err(format!(
                    "MD5 checksum missing in md5.txt for '{}' (partition '{target_name}')",
                    entry.zip_relpath
                ));
            }
            warnings.push(format!(
                "No MD5 entry in md5.txt for '{}' (manifest check overridden)",
                entry.zip_relpath
            ));
        }

        planned.push(PlannedPartition {
            base_label: entry.base_label.clone(),
            target_partition: target_name,
            mtd_num: mtd.num,
            mtd_size: mtd.size,
            erasesize: mtd.erasesize,
            zip_relpath: entry.zip_relpath.clone(),
            expected_md5,
            is_ubi: entry.is_ubi,
            file_size: None,
        });
    }

    if planned.is_empty() {
        return Err(format!(
            "firmware package contained no matching partitions for scope '{}'",
            scope.as_str()
        ));
    }

    planned.sort_by_key(|p| write_order_rank(&p.base_label));

    Ok(FlashPlan {
        active_slot,
        target_slot,
        scope,
        project_name: manifest.project_name.clone(),
        device_project_name: current_project.map(str::to_string),
        device_project_rev: current_rev.map(str::to_string),
        partitions: planned,
        warnings,
    })
}

