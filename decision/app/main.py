import asyncio
import os
import time
import uuid

import httpx
from fastapi import FastAPI, Response
from prometheus_client import (
    Gauge,
    Counter,
    Histogram,
    generate_latest,
    CONTENT_TYPE_LATEST,
)

from app.threat_index import ThreatIndexEngine
from app.cpl import PostureStateMachine, score_to_cpl
from app.ingestion import start_ingestion
from app.threat_index import ThreatEvent
from app.event_log import log_event

app = FastAPI(title="ARGUS PDP - Threat Index Engine")

engine = ThreatIndexEngine()
state_machine = PostureStateMachine()
_last_reported_cpl: dict[str, int] = {}
_pending_approvals: dict[str, dict] = {}
_physical_intrusion_active: dict[str, bool] = {}

PEP_URL = os.environ.get("ARGUS_PEP_URL", "http://localhost:8001/enforce")
N8N_CAPTURE_URL = "http://localhost:5678/webhook/capture"
N8N_VERIFY_URL = "http://localhost:5678/webhook/verify"
FORENSIC_CPL_THRESHOLD = 2
HITL_TIMEOUT_SECONDS = 30
OPA_DATA_URL = "http://localhost:8181/v1/data/cpl"

metric_threat_index = Gauge(
    "argus_threat_index", "Current Threat Index per asset", ["asset_id"]
)
metric_cpl = Gauge(
    "argus_cpl", "Current Containment Posture Level per asset", ["asset_id"]
)
metric_enforcement_actions = Counter(
    "argus_enforcement_actions_total", "Enforcement actions taken",
    ["asset_id", "cpl", "backend"],
)
metric_verification_results = Counter(
    "argus_verification_results_total", "Recovery verification outcomes",
    ["asset_id", "result"],
)
metric_forensic_captures = Counter(
    "argus_forensic_captures_total", "Forensic captures triggered", ["asset_id"],
)
metric_enforcement_latency = Histogram(
    "argus_detection_to_enforcement_seconds",
    "Seconds between the triggering event and enforcement action",
    ["asset_id"],
)


def _backend_name() -> str:
    if "8002" in PEP_URL:
        return "cilium"
    if "8001" in PEP_URL:
        return "nftables"
    return "unknown"


async def _request_hitl_approval(asset_id: str, cpl: int, suspect_ip: str | None) -> bool:
    approval_id = str(uuid.uuid4())[:8]
    _pending_approvals[approval_id] = {
        "asset_id": asset_id, "cpl": cpl, "suspect_ip": suspect_ip,
        "requested_at": time.time(), "decided": False, "decision": None,
    }
    print(f"[hitl] approval {approval_id} requested for CPL {cpl} on {asset_id} ({HITL_TIMEOUT_SECONDS}s window)")
    log_event("hitl_requested", f"Human approval requested for CPL {cpl} on {asset_id}", asset_id, cpl)

    deadline = time.time() + HITL_TIMEOUT_SECONDS
    while time.time() < deadline:
        entry = _pending_approvals.get(approval_id)
        if entry and entry["decided"]:
            del _pending_approvals[approval_id]
            print(f"[hitl] approval {approval_id} decided by human: {entry['decision']}")
            log_event("hitl_decided", f"Approval {approval_id} decided by human: {entry['decision']}", asset_id, cpl)
            return True
        await asyncio.sleep(1)

    _pending_approvals.pop(approval_id, None)
    print(f"[hitl] approval {approval_id} timed out - fail-closed, proceeding with containment")
    log_event("hitl_timeout", f"Approval {approval_id} timed out, fail-closed containment proceeded", asset_id, cpl)
    return True


async def _enforcement_loop():
    async with httpx.AsyncClient(timeout=20) as client:
        while True:
            for asset_id in engine.all_asset_ids():
                try:
                    eval_result = engine.evaluate(asset_id)
                    metric_threat_index.labels(asset_id=asset_id).set(eval_result["score"])

                    if _physical_intrusion_active.get(asset_id):
                        # Ground-truth override, symmetric to escalation: while the physical
                        # sensor still reports presence, CPL is held at 1 regardless of what
                        # the decayed digital Threat Index says. Time-based decay is the
                        # wrong recovery model for a physical fact - only the sensor
                        # confirming the room is empty (POST /physical-clear) releases this.
                        cpl = 1
                        pending_verification = False
                        state_machine.posture[asset_id] = 1
                    else:
                        cpl, pending_verification = state_machine.evaluate(
                            asset_id, eval_result["score"], eval_result["corroborated"]
                        )

                    if pending_verification:
                        try:
                            resp = await client.post(N8N_VERIFY_URL, json={"asset_id": asset_id})
                            result = resp.json()
                            if result.get("passed"):
                                target_cpl = score_to_cpl(eval_result["score"])
                                state_machine.posture[asset_id] = target_cpl
                                state_machine.last_change[asset_id] = time.time()
                                cpl = target_cpl
                                metric_verification_results.labels(asset_id=asset_id, result="passed").inc()
                                print(f"[recovery] verification PASSED for {asset_id}, de-escalating to CPL {cpl}")
                                log_event("verification_passed", f"Recovery verification passed for {asset_id}, de-escalated to CPL {cpl}", asset_id, cpl)
                            else:
                                metric_verification_results.labels(asset_id=asset_id, result="failed").inc()
                                print(f"[recovery] verification FAILED for {asset_id}: {result.get('reasons')} - holding at CPL {cpl}")
                                log_event("verification_failed", f"Recovery verification FAILED for {asset_id}: {result.get('reasons')}", asset_id, cpl, {"reasons": result.get("reasons")})
                        except (httpx.HTTPError, ValueError) as e:
                            metric_verification_results.labels(asset_id=asset_id, result="unreachable").inc()
                            print(f"[recovery] verification call failed: {type(e).__name__}: {e!r} - holding current posture (fail-closed)")

                    metric_cpl.labels(asset_id=asset_id).set(cpl)

                    if _last_reported_cpl.get(asset_id) != cpl:
                        state = engine.assets.get(asset_id)
                        suspect_ip = state.latest_network_src_ip() if state else None

                        try:
                            await client.put(f"{OPA_DATA_URL}/{asset_id}", json=cpl)
                            print(f"[api-pep] pushed CPL {cpl} for {asset_id} to OPA")
                        except (httpx.HTTPError, ValueError) as e:
                            print(f"[api-pep] OPA push failed: {type(e).__name__}: {e!r}")

                        if cpl <= FORENSIC_CPL_THRESHOLD:
                            await _request_hitl_approval(asset_id, cpl, suspect_ip)

                        try:
                            resp = await client.post(PEP_URL, json={
                                "asset_id": asset_id, "cpl": cpl, "suspect_ip": suspect_ip
                            })
                            action = resp.json().get("action")
                            print(f"[enforcement] CPL {cpl} for {asset_id} -> {resp.json()}")
                            log_event("enforcement", f"CPL {cpl} enforced for {asset_id} via {_backend_name()}: {action}", asset_id, cpl, {"backend": _backend_name(), "suspect_ip": suspect_ip})
                            metric_enforcement_actions.labels(
                                asset_id=asset_id, cpl=str(cpl), backend=_backend_name()
                            ).inc()
                            if resp.status_code == 200:
                                state = engine.assets.get(asset_id)
                                if state and state.events:
                                    latency = time.time() - max(e.timestamp for e in state.events)
                                    metric_enforcement_latency.labels(asset_id=asset_id).observe(latency)
                                    print(f"[eval] detection-to-enforcement latency for {asset_id}: {latency:.2f}s")
                        except (httpx.HTTPError, ValueError) as e:
                            print(f"[enforcement] FAILED to reach PEP: {type(e).__name__}: {e!r}")

                        if cpl <= FORENSIC_CPL_THRESHOLD:
                            try:
                                await client.post(N8N_CAPTURE_URL, json={
                                    "asset_id": asset_id, "suspect_ip": suspect_ip,
                                    "reason": f"escalation to CPL {cpl}"
                                })
                                print(f"[recovery] forensic capture triggered for {asset_id}")
                                log_event("forensic_capture", f"Forensic evidence captured for {asset_id} at CPL {cpl}", asset_id, cpl)
                                metric_forensic_captures.labels(asset_id=asset_id).inc()
                            except (httpx.HTTPError, ValueError) as e:
                                print(f"[recovery] capture trigger failed: {type(e).__name__}: {e!r}")

                        _last_reported_cpl[asset_id] = cpl
                except Exception as e:
                    print(f"[enforcement] UNEXPECTED error processing {asset_id}: {type(e).__name__}: {e} - continuing to next cycle")
            await asyncio.sleep(2)


@app.on_event("startup")
async def startup():
    asyncio.create_task(start_ingestion(engine))
    asyncio.create_task(_enforcement_loop())


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/status")
def status():
    now = time.time()
    result = {}
    for asset_id in engine.all_asset_ids():
        eval_result = engine.evaluate(asset_id)
        cpl, _ = state_machine.evaluate(
            asset_id, eval_result["score"], eval_result["corroborated"]
        )
        last_change = state_machine.last_change.get(asset_id)
        result[asset_id] = {
            "threat_index": eval_result["score"],
            "corroborated": eval_result["corroborated"],
            "cpl": cpl,
            "seconds_since_last_cpl_change": round(now - last_change, 1) if last_change else None,
        }
    return result


@app.get("/metrics")
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/pending-approvals")
def pending_approvals():
    return _pending_approvals


@app.post("/pending-approvals/{approval_id}/decide")
def decide_approval(approval_id: str, decision: dict):
    if approval_id in _pending_approvals:
        _pending_approvals[approval_id]["decision"] = decision.get("approved", False)
        _pending_approvals[approval_id]["decided"] = True
    return {"status": "recorded"}


@app.post("/physical-intrusion")
async def physical_intrusion(payload: dict):
    asset_id = payload.get("asset_id", "server-room")
    now = time.time()

    _physical_intrusion_active[asset_id] = True

    event = ThreatEvent(
        timestamp=now, domain="physical",
        signature="Physical IDS - motion detected in server room",
        S=10.0, C=1.0, asset_id=asset_id, src_ip=None,
    )
    engine.ingest(event)

    state_machine.posture[asset_id] = 1
    state_machine.last_change[asset_id] = now
    _last_reported_cpl[asset_id] = 0

    print(f"[physical] INTRUSION DETECTED for {asset_id} - forced to CPL 1 (ground-truth override, holds until physically cleared)")
    log_event("physical_intrusion", f"Physical IDS detected motion in {asset_id} - forced CPL 1", asset_id, 1)
    return {"status": "escalated", "asset_id": asset_id, "cpl": 1}


@app.post("/physical-clear")
async def physical_clear(payload: dict):
    asset_id = payload.get("asset_id", "server-room")
    _physical_intrusion_active[asset_id] = False
    print(f"[physical] room confirmed clear for {asset_id} - normal verification-gated recovery now permitted")
    log_event("physical_clear", f"Physical IDS confirmed {asset_id} clear - normal recovery resumed", asset_id)
    return {"status": "cleared", "asset_id": asset_id}
