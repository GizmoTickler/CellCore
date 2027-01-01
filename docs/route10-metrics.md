# Upstream Router → Modem Metrics & Failover Hints (`r10-modem-ctl`)

Upstream dual-WAN routers (such as an Alta Route10 or Linux edge gateway) can scrape zero-AT-overhead Prometheus metrics, push deterministic failover-role hints, and trigger staged recovery over verified HTTPS (`GET /api/v1/metrics`, `POST /api/v1/failover/role`, `POST /api/v1/failover/recovery` using Bearer tokens — **recommended**), or via legacy forced-command SSH (`command="/usr/sbin/r10-modem-ctl"` in `authorized_keys`).

---

## V7 downstream observations (`GET /api/v1/assurance/router` & `POST /api/v1/assurance/observations`)

> **Implementation status (M4 verified):** `GET /api/v1/assurance/router` (`read`/`rw`/`reporter`) and `POST /api/v1/assurance/observations` (`TokenKind::Reporter` only) are live and integrated with `GET /api/v1/assurance` and `GET /api/v1/assurance/incidents`. Existing `read`/`rw` tokens, SSH commands, and role hints do not submit observations.

- GET `/api/v1/assurance/router`: return a daemon epoch, generation
  (boot, SIM, bearer, mode), per-family sequence, 60-second refresh
  interval and 180-second maximum validity. Re-poll after reconnect.
- POST `/api/v1/assurance/observations`: require a paired reporter
  limited to these two operations. Bind identity at authentication, not
  from JSON. Require current epoch and generation, positive per-family
  sequence, family (v4/v6), downstream vantage, cellular path, ageMs,
  ttlMs, owner (router/none/unknown) and passed boolean. Reject extra
  fields, including destinations and commands. Never substitute fiber.
- Require newer sequence and sample time, ageMs below ttlMs and no
  greater than uptime. Expire at monotonic receipt plus ttlMs minus
  ageMs. Keep sequence fences after expiry. Unknown or inconsistent
  shaping ownership prevents verification. No router shaper does not
  imply exclusive local control.
- Discard both slots and invalidate the binding on revocation or
  generation change. On reporter loss mark expired samples stale and
  withhold dependent trials without changing routing. To resume v6
  behavior stop the reporter, revoke pairing and retain the existing
  status poll, role hints and emergency controls.

## `r10-modem-ctl` Subcommands

| Command | Output | Modem Cost |
|---|---|---|
| `status` | 19 baseline RF/WAN keys + 6 proactive PHY capacity / `IPAv5.5` offload keys (+ `maintenance_pause=1` during alignment, LinkWatch recovery, or cell-lock recovery) | Cached daemon state (`0` extra AT commands in native/HAL steady state) |
| `metrics` | Prometheus text exposition (`0.0.4`, `cellcore_*` series) | Read from cached daemon memory (`0` AT commands; exits `1` with empty stdout if unavailable) |
| `role active` / `role standby` | `result=ok role=<role> ttl_s=180` (also `POST /api/v1/failover/role` over HTTPS) | None; sets authoritative 180 s failover-role hint (active also triggers an immediate liveness probe) |
| `wan-restart` / `modem-reset` / `reboot` | Recovery status lines (also `POST /api/v1/failover/recovery` over HTTPS) | Triggers native QRTR/WDS reconnect (or vendor bearer reset) immediately; never blocked by the UI failover guard |

The exact same Prometheus exposition is served at `GET /api/v1/metrics` (authenticated via browser session or a `read` API token), while real-time QoS controllers can subscribe to `GET /api/v1/dataplane/phy-capacity/stream` (`<= 100 ms` SSE).

---

## Example `cell-watchdog.sh` Integration (Route10 / OpenWrt Edge Router)

Fetch `metrics` alongside the 60-second `status` poll and write atomically into tmpfs (`/tmp/cellmon/modem.prom`):

```diff
  MDIR="/tmp/cellmon"
  PROM_FILE="$MDIR/watchdog.prom"
+MODEM_PROM="$MDIR/modem.prom"
  STATE_FILE="$MDIR/watchdog.state"
```

```diff
      # Modem RF Telemetry Poll (every 60s when modem_lan_up=1 or flagged)
      if [ "$modem_lan_up" -eq 1 ]; then
          if [ "$need_rf_poll" -eq 1 ] || [ $((now_s - last_rf_poll)) -ge 60 ]; then
              status_out=$(modem_ssh status || true)
              ...
              last_rf_poll="$now_s"
              need_rf_poll=0
+
+            # Modem-side Prometheus metrics (cached state on the modem, zero AT overhead).
+            metrics_out=$(modem_ssh metrics 2>/dev/null || true)
+            case "$metrics_out" in
+                "# HELP cellcore_"*)
+                    printf "%s\n" "$metrics_out" > "${MODEM_PROM}.tmp" && mv "${MODEM_PROM}.tmp" "$MODEM_PROM"
+                    ;;
+                *)
+                    rm -f "$MODEM_PROM"
+                    ;;
+            esac
          fi
      else
+        rm -f "$MODEM_PROM"
          modem_at_poll_ok=-1
```

### Prometheus Scrape Job

```yaml
- job_name: cellular-modem
  metrics_path: /modem.prom
  static_configs:
    - targets: ["<router-lan-ip>:9100"]
```

Or scrape `cellcored` directly over HTTPS using a `read` API token (`docs/API_TOKENS.md`):

```yaml
- job_name: cellcore-direct
  scheme: https
  metrics_path: /api/v1/metrics
  authorization:
    type: Bearer
    credentials_file: /etc/prometheus/cellcore-read.token
  static_configs:
    - targets: ["<modem-lan-ip>:443"]
```

---

## Failover Detection & Authoritative Role Hints

Without an external hint, `cellcored` detects active failover traffic automatically when `rmnet` throughput stays busy for `20 s` (10 s average `>= 2 Mbit/s`, or light traffic `>= 50 pps` + `>= 64 kbit/s` — well above standby autorate/watchdog pings) and returns to standby after `5 min` of quiet.

An upstream router can make failover state exact by pushing `role active` or `role standby` every 60 s (a fresh hint within `180 s` always overrides traffic heuristics):

```sh
if [ -f "$MDIR/failover_active" ]; then
    modem_ssh "role active" >/dev/null 2>&1 || true
else
    modem_ssh "role standby" >/dev/null 2>&1 || true
fi
```

While failover is active, `cellcored` automatically defers scheduled reboots, cell-lock schedules, MBN/APN realignment, and disruptive LinkWatch CFUN/SIM cycles, and gates disruptive HTTP/UI actions with HTTP `409` (`failover_active`) unless `"force": true` is passed.

---

## Metric Reference (CellCore v7.0.0)

All series are prefixed `cellcore_` with bounded label cardinality:

| Metric | Type | Labels |
|---|---|---|
| `build_info` | gauge | `version` |
| `process_cpu_seconds_total`, `process_resident_memory_bytes`, `process_open_fds` | counter / gauge | – |
| `qmi_indications_total` | counter | `type` (`signal`, `sys_info`, `wds_status`, `rf_band`, `ca_info`) |
| `indication_to_consumer_duration_ms`, `indication_to_consumer_last_ms` | histogram / gauge | `le` / – |
| `supervisor_pass_duration_ms`, `supervisor_pass_last_ms` | histogram / gauge | `le` / – |
| `http_api_request_duration_ms`, `http_api_requests_total` | histogram / counter | `le` / – |
| `reconnect_total`, `reconnect_duration_ms_sum`, `reconnect_duration_last_ms`, `wan_gap_last_ms` | counter / gauge | – |
| `read_cache_hits_total`, `read_cache_misses_total`, `passive_stall_probes_total` | counter | – |
| `snapshot_age_seconds`, `cfun`, `registered` | gauge | – |
| `rsrp_dbm`, `rsrq_db`, `sinr_db`, `antenna_chain_present` | gauge | `chain` (`0`–`3`) |
| `antenna_active_chains`, `antenna_rsrp_spread_db` | gauge | – |
| `serving_cell_info` (`=1`) | gauge | `rat`, `band`, `pci`, `arfcn`, `duplex` |
| `serving_rsrp_dbm`, `serving_rsrq_db`, `serving_sinr_db`, `tx_power_dbm`, `nsa_nr5g_rsrp_dbm`, `nsa_nr5g_sinr_db` | gauge | – |
| `ca_components`, `ca_bandwidth_mhz`, `ul_ca_active`, `ul_bandwidth_mhz` | gauge | – |
| `ca_component_bandwidth_mhz`, `ca_component_dl_mimo_layers`, `ca_component_ul_mimo_layers` | gauge | `index`, `role`, `band` |
| `timing_advance` / `timing_advance_meters` | gauge | `rat` (`lte`/`nr`) / – |
| `temperature_celsius` | gauge | `sensor` |
| `at_channel_healthy`, `at_queue_depth`, `at_last_latency_seconds` | gauge | – |
| `at_commands_total` / `at_failures_total` / `at_latency_seconds` | counter / counter / histogram | – / `kind` / `le` |
| `wan_throughput_bps`, `data_cycle_bytes`, `data_today_bytes`, `data_lifetime_bytes` | gauge / counter | `direction` |
| `data_cycle_projected_bytes`, `data_cycle_days`, `data_cycle_days_elapsed`, `data_quota_bytes`, `data_cycle_used_ratio`, `standby_bytes_today` | gauge | – |
| `ping_up`, `ping_latency_ms`, `ping_latency_avg_ms`, `ping_loss_ratio` | gauge | – |
| `quecwatch_enabled`, `quecwatch_retry`, `quecwatch_state`, `cell_lock_active`, `cell_lock_bypassed` | gauge | `state` |
| `speedtest_last_{timestamp_seconds,download_mbps,upload_mbps,ping_ms,jitter_ms}`, `speedtest_{dl,ul}_loaded_latency_ms` | gauge | – |
| `memory_bytes`, `flash_bytes`, `process_resident_memory_bytes`, `process_open_fds` | gauge | `type` / – |
| `conntrack_entries`, `conntrack_max`, `device_uptime_seconds`, `wan_up`, `wan_session_uptime_seconds`, `eth0_speed_mbps` | gauge | – |
| `wan_disconnects_total`, `iface_{rx,tx}_{errors,drops}_total` | counter | – / `iface` |
| `cloudflared_up`, `cloudflared_ha_connections` | gauge | – |
| `events_total` | counter | `type` |
| `failover_active`, `failover_hint_fresh`, `failover_avg_bps`, `failover_baseline_bps`, `failover_episode_seconds`, `failover_episode_bytes`, `failover_source`, `failover_episodes_total` | gauge / counter | `source` |
| `notifications_{sent,failed}_total`, `notifications_suppressed_total`, `notifications_dropped_total` | counter | `sink` / `reason` |
| `dataplane_mode`, `dataplane_wds_connected`, `dataplane_ipa_clk_mhz`, `dataplane_tuning_warnings`, `ipa_hardware_offload_pct` | gauge | `mode` / `family` |
| `dataplane_indications_total`, `dataplane_netlink_updates_total`, `qrtr_ssr_total` | counter | – |
| `nr5g_csi_{ri,cqi}`, `nr5g_tx_power_dbm`, `nr5g_tx_headroom_db`, `nr5g_pathloss_db`, `nr5g_{dl,ul}_{mcs,mod_order}`, `nr5g_mimo_layers`, `nr5g_active_rank`, `nr5g_ssb_beam_id`, `nr5g_five_qi`, `nr5g_ambr_mbps`, `air_cipher_null`, `rrc_state_code`, `nr5g_{dl,ul}_bler_pct`, `lte_dl_bler_pct` | gauge | `channel` / `apn` / `qfi` / `direction` |
| `rrc_residency_seconds_total` | counter | `state` (`connected`, `idle`, `inactive`) |
| `qmi_tmd_throttling`, `qmi_tmd_mitigation_level`, `qmi_sar_state`, `tls_cert_acme_active`, `tls_cert_days_remaining` | gauge | `device` |
| `wan_family_evidence`, `wan_family_evidence_age_seconds`, `wan_observed_counter_bps` | gauge | `family`, `vantage`, `verdict` / `direction` |
| `wan_family_usable` *(deprecated in 7.x)* | gauge | `family` |

---

## Example Prometheus Alert Rules

```yaml
- alert: BackupModemCarryingTraffic
  expr: cellcore_failover_active == 1
  for: 2m
- alert: BackupModemStandbyLeak
  expr: cellcore_standby_bytes_today > 200 * 1024 * 1024
- alert: BackupModemNotRegistered
  expr: cellcore_registered == 0
  for: 5m
- alert: BackupModemATChannelSlow
  expr: histogram_quantile(0.95, rate(cellcore_at_latency_seconds_bucket[15m])) > 2
```
