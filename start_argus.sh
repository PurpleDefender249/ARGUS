#!/bin/bash
set -e
ARGUS_HOME=~/argus

echo "=== Starting ARGUS full stack ==="

echo "[1/5] System services..."
sudo systemctl start suricata wazuh-manager k3s 2>/dev/null || true

echo "[2/5] Docker containers..."
for c in argus-n8n argus-prometheus argus-grafana argus-opa argus-envoy; do
    docker start "$c" 2>/dev/null || echo "  WARNING: $c not found, may need manual creation"
done

echo "[3/5] Testbed apps..."
docker start web-frontend customer-database 2>/dev/null || true

echo "[4/5] Python services (tmux session 'argus')..."
tmux kill-session -t argus 2>/dev/null || true
tmux new-session -d -s argus -n pdp \
  "cd $ARGUS_HOME/decision && source .venv/bin/activate && sudo -E ARGUS_PEP_URL=http://localhost:8002/enforce .venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8000"
tmux new-window -t argus -n pep-nft \
  "cd $ARGUS_HOME/enforcement/network_pep && source .venv/bin/activate && sudo .venv/bin/python -m uvicorn pep:app --host 0.0.0.0 --port 8001"
tmux new-window -t argus -n pep-cilium \
  "cd $ARGUS_HOME/enforcement/cilium_pep && source .venv/bin/activate && sudo .venv/bin/python -m uvicorn pep:app --host 0.0.0.0 --port 8002"
tmux new-window -t argus -n forensics \
  "cd $ARGUS_HOME/recovery/forensics_service && source .venv/bin/activate && sudo .venv/bin/python -m uvicorn forensics:app --host 0.0.0.0 --port 8003"
tmux new-window -t argus -n verify \
  "cd $ARGUS_HOME/recovery/verification_service && source .venv/bin/activate && .venv/bin/python -m uvicorn verify:app --host 0.0.0.0 --port 8004"

echo "[5/5] Waiting for services to bind..."
sleep 8
$ARGUS_HOME/check_services.sh

echo "=== Done. Attach with: tmux attach -t argus ==="
