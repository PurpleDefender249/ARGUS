# Testbed Apps (Phase 9)

- web-frontend: OWASP Juice Shop (intentionally vulnerable training app),
  172.30.0.10, published on host as 192.168.50.10:8080.
- customer-database: Postgres, 172.30.0.20, internal-only (not exposed to
  Kali directly) - simulates a realistic sensitive-tier topology.
- argus-datacenter Docker network (172.30.0.0/24).
- Suricata now monitors two interfaces: ens34 (external) and the
  argus-datacenter bridge (inter-container), enabling lateral-movement
  detection between web-frontend and customer-database.
- PDP now resolves real per-asset attribution (app/config.py
  resolve_asset_id) instead of defaulting everything to argus-host.
- Section 4.3's dependency-aware hard constraint is now actually enforced
  in both PEPs: the host's management IP cannot be blocked below CPL 1.
- Container-level host agents (Wazuh) deliberately deferred - these are
  network-facing assets, appropriately covered by Suricata.
- Lateral movement demonstrated via direct pivot simulation
  (docker exec + nc) rather than a full exploit chain, since detection
  and containment response - not red-team tradecraft - is this
  project's contribution.

## Phase 9 final verification (complete)
Full multi-asset scenario proven with real, independent evidence:
- web-frontend: real SQL injection (Juice Shop admin bypass, valid JWT
  returned), Nmap reconnaissance scan, sustained attacker traffic -
  agent correctly returned Confirmed Attack (S~7-8, C~0.85-0.9) across
  multiple distinct signatures, all correctly attributed via
  resolve_asset_id rather than defaulting to argus-host.
- customer-database: single lateral-movement probe (via a network-
  attached pivot-simulation container, since Juice Shop's image ships
  no shell for docker exec) - agent correctly returned Insufficient
  Context given a single uncorroborated event, demonstrating the
  design's intended caution rather than over-triggering on ambiguous
  single-signal evidence.
- Final /status confirmed three genuinely independent per-asset Threat
  Index values reflecting exactly what happened to each asset
  (web-frontend 51.51, argus-host 13.65, customer-database 0.01) -
  direct proof the dependency-aware, multi-asset architecture designed
  since Section 4.3 functions correctly under real, simultaneous,
  differentiated attack conditions.
- Overbroad legacy test rules removed; SURICATA protocol-anomaly noise
  correctly excluded from agent invocation while still logged for
  visibility.
