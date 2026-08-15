# Decision Layer (Phase 4)

Native Python/FastAPI PDP, run via venv for now (containerization deferred
to Phase 5, when it joins the enforcement layer's Docker network).

Run: `sudo .venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8000`
Requires read access to /var/log/suricata/eve.json and
/var/ossec/logs/alerts/alerts.json - currently run as root; revisit
permissions when containerized.

GET /status - current Threat Index, corroboration, CPL per asset
GET /health - liveness check
