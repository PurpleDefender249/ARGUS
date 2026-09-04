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
