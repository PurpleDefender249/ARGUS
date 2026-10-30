<p align="center">
  <img src="reporting/static/logo.png" alt="ARGUS logo" width="220"/>
</p>

<h1 align="center">ARGUS</h1>
<h3 align="center">Adaptive Response &amp; Graduated Universal Segmentation</h3>

<p align="center">
  <em>A self-defending data center — detect, decide, contain, verify, recover.</em>
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-PDP-009688?logo=fastapi&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/Docker-testbed-2496ED?logo=docker&logoColor=white">
  <img alt="Suricata" src="https://img.shields.io/badge/Suricata-NIDS-EF3B2D">
  <img alt="Wazuh" src="https://img.shields.io/badge/Wazuh-HIDS-3C8DBC">
  <img alt="Grafana" src="https://img.shields.io/badge/Grafana-live%20monitoring-F46800?logo=grafana&logoColor=white">
</p>

> **Final-year project** · Elmutaz Hussain · Lincoln University College  
> **Scope:** functional proof-of-concept, demonstrated end-to-end in an isolated lab.

---

## Why ARGUS

Attackers no longer need hours. Industry breakout time fell from **79 minutes (2022)** to **48 minutes (2024)**, with the fastest full breakout at **51 seconds**. Yet the average breach still takes **241 days** to contain (IBM, 2025).

The gap is not detection. It is **response**: a ticket, an approval, a firewall rule edited by hand.

Static segmentation stops nothing once an attacker has a valid password. A blind "block everything" switch takes down the services you are trying to protect. ARGUS is built for the space between those two failures.

## What it does

ARGUS closes the loop:

1. **Sense** — Suricata sees the network; Wazuh sees the host; an Arduino radar covers the door.
2. **Decide** — a Threat Index (0–100) combines severity, confidence, asset sensitivity, age, and burst velocity.
3. **Contain** — five Containment Posture Levels (CPL 5 → 1), from watch-only to total isolation.
4. **Verify** — recovery only after integrity checks and corroboration pass.
5. **Record** — every decision is written to an event log and rendered as a PDF report.

```mermaid
flowchart LR
    S[Sense<br/>Suricata · Wazuh · Arduino] --> D[Decide<br/>Threat Index → CPL]
    D -->|ambiguous event| A[Investigation Agent<br/>read-only tools]
    A -->|verdict + S/C| D
    D --> E[Enforce<br/>nftables · Cilium · Envoy + OPA]
    E --> V[Verify<br/>integrity + corroboration]
    V -->|clean| R[Recover<br/>step down]
    V -->|compromised| H[Hold<br/>fail-closed]
    D --> O[Observe<br/>Grafana · audit log · PDF]
```

## The five postures

| CPL | Posture | What happens |
|---|---|---|
| **5** | Monitor | Normal access; the PDP watches. |
| **4** | Elevate | Internal alert; externally normal. |
| **3** | Heightened | Read-only: GET allowed, writes denied. |
| **2** | Containment | Human-gated block of the attacker IP; fail-closed on timeout. |
| **1** | Isolation | Full isolation; only level allowed to touch the control plane. |

## What the demo proves

- **Noise does not escalate** — 0 of 5 isolated host events escalated; the score decays and posture holds at 5.
- **Real attacks are corroborated** — a scan plus an agent verdict steps the web tier 5 → 4 → 3.
- **Containment is proportional** — at CPL 3 the app still reads (`GET 200`) but refuses writes (`POST 403`).
- **The human gate fails closed** — a 30-second approval timeout still produces a kernel block.
- **The control plane is untouchable** — blocking it is refused until CPL 1.
- **Recovery refuses to lie** — a tampered `/etc/passwd` holds the posture; restoring it releases.
- **Attribution is per asset** — the web tier is contained while the database is flagged on its own.
- **The door is covered** — a physical intrusion forces CPL 1 and holds while the room is occupied.
- **Everything is recorded** — the event log becomes a downloadable PDF report.

## Measured results

| Metric | Result |
|---|---|
| Detection → first enforcement | **0.07–1.98 s** for automatic escalations (target < 5 s) |
| False escalations under noise | **0 / 5** |
| Containment precision | only the attacked asset moved; the control plane stayed at CPL 5 |
| Recovery integrity | refused while tampered; released when clean |
| Reproducibility | one-command stack + evaluation harness; reproduced on two enforcement backends |
| Agent restraint | `Insufficient Context` on ambiguous events; HITL timeout → fail-closed |

## Tech stack

| Layer | Technology |
|---|---|
| Sensing | Suricata (NIDS), Wazuh (HIDS) |
| Decision | Python 3.12, FastAPI, custom Threat Index + CPL engine |
| AI investigation | single bounded agent, read-only tools |
| Enforcement | nftables, Cilium/eBPF, Envoy + Open Policy Agent |
| Orchestration | n8n |
| Observability | Prometheus, Grafana |
| Reporting | SQLite event log + PDF generator |
| Physical | Arduino Uno, ultrasonic radar, LCD, buzzer |

## Quick start

```bash
git clone git@github.com:PurpleDefender249/ARGUS.git
cd ARGUS
./start_argus.sh
./check_services.sh
```

Check the live posture:

```bash
curl -s localhost:8000/status
```

| Service | URL |
|---|---|
| PDP | `http://<soc-ip>:8000` |
| Grafana | `http://<soc-ip>:3000` |
| Reporting | `http://<soc-ip>:8005` |

## Repository layout

```text
decision/        PDP, Threat Index, CPL state machine, investigation agent
sensing/         Suricata and Wazuh integration
enforcement/     network PEP (nftables), Cilium PEP, API PEP (Envoy + OPA)
recovery/        forensics, verification, n8n workflows
reporting/       PDF reports and branded UI
observability/   Prometheus and Grafana configuration
eval/            SM1–SM6 evaluation harness
start_argus.sh   one-command stack
```

## Known limitations

- The raw application port `:8080` bypasses the API PEP; the enforced path is `:10080`.
- The PDP is a single in-memory instance — no high availability.
- The investigation agent is a bounded classifier; it never issues enforcement actions.
- This is a testbed-scale proof-of-concept, not a production-hardened product.

## Disclaimer

Educational demonstration only. All attacks were performed against systems I own, in an isolated lab. This is not an attack tutorial; unauthorized access is a criminal offence.

---

<p align="center">
  <strong>Elmutaz Hussain</strong> · <a href="https://github.com/PurpleDefender249">@PurpleDefender249</a><br/>
  Lincoln University College
</p>
