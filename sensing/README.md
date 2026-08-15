# Sensing Layer (Phase 3)

- Suricata: native install, watching `ens37` (internal network), ET Open ruleset via suricata-update.
  Alerts: /var/log/suricata/eve.json (event_type: alert)
- Wazuh: Manager + local Agent, native install, indexer/dashboard deliberately omitted
  (Grafana serves as the project's dashboard per Section 4.9; PDP reads alerts directly).
  Alerts: /var/ossec/logs/alerts/alerts.json
