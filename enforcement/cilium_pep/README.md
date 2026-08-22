# Cilium/eBPF Enforcement Backend (Phase 5b)

k3s (flannel/kube-proxy disabled) + Cilium as CNI, host firewall enabled.
Enforces via eBPF host-firewall policies (CiliumClusterwideNetworkPolicy)
rather than netfilter/nftables - same PDP-facing API (/enforce, /rules) as
the Phase 5 nftables PEP, running on port 8002 instead of 8001, so either
backend can be selected without changing PDP code.

Host-level only for now (no CiliumNetworkPolicy at the pod level) since no
containerized workloads exist until Phase 9 - Cilium's workload-level
segmentation becomes meaningful once real multi-container assets exist.

Baseline policy (argus-baseline-allow) explicitly allows all ingress at
CPL 5, making the "no restriction" state an auditable policy rather than
the mere absence of one.
