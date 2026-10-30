#!/bin/bash
echo "=== System services (should already be running via systemd) ==="
systemctl is-active suricata && echo "  Suricata: OK" || echo "  Suricata: DOWN - run: sudo systemctl start suricata"
systemctl is-active wazuh-manager && echo "  Wazuh: OK" || echo "  Wazuh: DOWN - run: sudo systemctl start wazuh-manager"
systemctl is-active k3s && echo "  k3s: OK" || echo "  k3s: DOWN - run: sudo systemctl start k3s"

echo ""
echo "=== Docker containers (should auto-start; verifying) ==="
for c in argus-n8n argus-prometheus argus-grafana; do
  status=$(docker inspect -f '{{.State.Status}}' $c 2>/dev/null)
  if [ "$status" == "running" ]; then
    echo "  $c: OK"
  else
    echo "  $c: $status - run: docker start $c"
  fi
done

echo ""
echo "=== Manually-run Python services (check by port) ==="
for entry in "8000:PDP" "8001:PEP-nftables" "8002:PEP-cilium" "8003:Forensics" "8004:Verification"; do
  port="${entry%%:*}"
  name="${entry##*:}"
  if curl -s -o /dev/null -w "" --max-time 2 http://localhost:$port/health 2>/dev/null || \
     curl -s -o /dev/null --max-time 2 http://localhost:$port/rules 2>/dev/null || \
     curl -s -o /dev/null --max-time 2 http://localhost:$port/cases 2>/dev/null || \
     curl -s -o /dev/null --max-time 2 -X POST http://localhost:$port/verify 2>/dev/null; then
    echo "  $name (:$port): OK"
  else
    echo "  $name (:$port): DOWN - needs manual start"
  fi
done
