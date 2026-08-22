## Phase 5 final verification (complete loop, confirmed)
Full escalation CPL 5->4->2->1 driven by real Suricata+Wazuh telemetry;
correct attacker IP identified via direction-aware src_ip tracking;
real nftables block confirmed via 100% packet loss on the attacker side
during containment; automatic de-escalation and rule clearance confirmed
once threat activity ceased. nftables table persistence fixed via
/etc/nftables.conf + systemctl enable nftables.
## A/B comparison: nftables vs. Cilium (Phase 5b)
Both backends independently verified against the identical trigger scenario
(10-ping burst + failed sudo/ssh attempts), swapped via ARGUS_PEP_URL with
zero PDP code changes:
- nftables: CPL 5->4->3->2->1, real kernel-level drop confirmed via 100%
  packet loss on the attacker side.
- Cilium (eBPF host firewall): CPL 5->4->1, real eBPF-enforced drop
  confirmed via 100% packet loss on the attacker side.
Both backends correctly de-escalated and cleared their respective rules
once the Threat Index decayed and the stabilization window elapsed.
Enforcement/de-enforcement is asynchronous relative to PDP decision
timestamps - a small real gap exists between "CPL changed" and "rule
applied/removed," relevant to Success Metric 1 (detection-to-enforcement
latency) in the evaluation chapter.
