#!/bin/bash
echo "=== ARGUS Evaluation Suite ==="
RESULTS=~/argus/eval/results_$(date +%Y%m%dT%H%M%S).md
echo "# ARGUS Evaluation Run $(date)" > $RESULTS

echo "## Test 1: False-escalation rate under noise" >> $RESULTS
echo "Sending 5 isolated, uncorroborated single-domain events, 90s apart..." | tee -a $RESULTS
for i in 1 2 3 4 5; do
    printf 'wrongpass\n' | sudo -S true 2>/dev/null
    sleep 90
done
STATUS=$(curl -s http://localhost:8000/status)
echo "Final /status after isolated-event sequence: $STATUS" >> $RESULTS
echo "Expected: cpl unchanged from 5 throughout (no single-domain escalation)" >> $RESULTS

echo "## Test 2: Detection-to-enforcement latency (Prometheus histogram)" >> $RESULTS
curl -s http://localhost:8000/metrics | grep argus_detection_to_enforcement >> $RESULTS

echo "## Test 3: Control-plane protection (Section 4.3 hard constraint)" >> $RESULTS
R1=$(curl -s -X POST http://localhost:8001/enforce -H "Content-Type: application/json" -d '{"asset_id":"argus-host","cpl":2,"suspect_ip":"192.168.50.10"}')
R2=$(curl -s -X POST http://localhost:8001/enforce -H "Content-Type: application/json" -d '{"asset_id":"argus-host","cpl":1,"suspect_ip":"192.168.50.10"}')
curl -s -X POST http://localhost:8001/enforce -H "Content-Type: application/json" -d '{"asset_id":"argus-host","cpl":5,"suspect_ip":"192.168.50.10"}' > /dev/null
echo "CPL 2 attempt (expect REFUSED): $R1" >> $RESULTS
echo "CPL 1 attempt (expect blocked): $R2" >> $RESULTS

echo "## Test 4: Recovery verification gate (see Phase 6 log excerpts - not re-run here to avoid disrupting a clean system)" >> $RESULTS

echo "=== Results written to $RESULTS ==="
cat $RESULTS
