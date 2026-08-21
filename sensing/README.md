# Sensing Layer (Phase 3)

- Suricata: native install, watching `ens37` (internal network), ET Open ruleset via suricata-update.
  Alerts: /var/log/suricata/eve.json (event_type: alert)
- Wazuh: Manager + local Agent, native install, indexer/dashboard deliberately omitted
  (Grafana serves as the project's dashboard per Section 4.9; PDP reads alerts directly).
  Alerts: /var/ossec/logs/alerts/alerts.json
## Observed: intermittent per-event detection gaps in Suricata
During Phase 5 testing, isolated repeated trigger events (e.g. single ICMP
pings spaced 60s apart) showed Suricata's detection engine occasionally
failing to alert on an otherwise well-formed, correctly-decoded packet
(confirmed via decoder-level counters incrementing while the alert counter
did not; kernel_drops remained 0 throughout). Pattern: roughly 1-in-3
isolated events missed, independent of rule/protocol/thread count (tested
with cluster_flow threading and threads:1). Root cause not conclusively
identified after extensive isolation (routing, threading, kernel drops,
JSON logging, and file-tailing were all ruled out via direct engine
counters). This is treated as a known reliability characteristic rather
than a blocking defect - it's the underlying reason ARGUS's corroboration
gate and accumulating Threat Index (not single-event triggers) are the
basis for escalation decisions, per Section 4.4.
## Root cause identified: Suricata "IP-only" rule optimization
Confirmed via Suricata's official documentation (rules/rules-internals):
IP-only signatures (no content/app-layer match, like the ARGUS test rules)
are evaluated only once per flow direction, for the first packet in that
direction - a deliberate performance optimization, not a bug. Combined with
the default 300s "established" flow timeout for ICMP, repeated test
triggers within 5 minutes of each other hit the same flow and correctly do
not re-alert. Fixed for testing by reducing flow-timeouts.default.established
to 15s in suricata.yaml. Production implication: this reinforces why ARGUS's
Threat Index accumulates across multiple distinct signal types (Sec 4.4)
rather than depending on repeated identical single-signature alerts.
