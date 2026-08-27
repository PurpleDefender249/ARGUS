# Observability (Phase 7)

Prometheus + Grafana, both Docker with --network host (same reasoning as
n8n - services run natively on the host, not in containers).

PDP exposes /metrics (prometheus_client): argus_threat_index, argus_cpl,
argus_enforcement_actions_total, argus_verification_results_total,
argus_forensic_captures_total.

Scope decisions:
- Audit trail implemented as labeled Prometheus counters + Grafana table,
  not a full log-aggregation stack (Loki) - deferred, noted in Section 7
  gap analysis, given resource constraints on this host.
- HITL approval panel built as working infrastructure (PDP endpoints
  /pending-approvals, decide-approval; Grafana table via Infinity plugin)
  but intentionally has no real data yet - populated starting Phase 8,
  once the Investigation Agent exists to actually propose high-impact
  actions requiring approval.
- PEP services don't yet expose native Prometheus metrics; only the PDP
  is scraped for now.
## Environment incident: port 9090 conflict
A snap-installed Prometheus (unrelated to this project, cause not
identified - likely a side effect of an earlier install, similar to the
Phase 5 MicroK8s incident) was found bound natively to port 9090,
preventing the ARGUS Prometheus container from starting (repeated
"address already in use" crash loop, and separately a default-config-path
bug when the --web.listen-address flag was appended without an explicit
--config.file flag). Fixed by running ARGUS's Prometheus on port 9091
instead, with --config.file, --storage.tsdb.path, and --web.listen-address
all set explicitly. Grafana's data source updated to localhost:9091.
The snap prometheus service was stopped and disabled to avoid future
resource contention and environmental ambiguity.
## Grafana panel notes
- Counter metrics (enforcement actions, verification outcomes) must be
  queried with rate()/increase() in time-series/bar-chart panels, or via
  Type: Instant in table panels - raw Counter values otherwise repeat
  across every scrape interval they remain visible in, which looks like
  duplicate events but is actually correct Prometheus Counter semantics.
- httpx client timeout in the PDP's enforcement loop increased 10s -> 20s
  after forensic capture calls (tcpdump + n8n overhead) were timing out.
## Note on evidence and version control
recovery/evidence/ is intentionally excluded from git (.gitignore) - real
forensic evidence belongs in its own protected, immutable storage location
(Section 4.7's WORM design), not in a source-control history alongside
application code. Grafana's and n8n's internal databases are similarly
excluded as regenerable runtime state, not source artifacts.
