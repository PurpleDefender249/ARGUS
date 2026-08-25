import asyncio
import os
import time
import httpx
from fastapi import FastAPI
from app.threat_index import ThreatIndexEngine
from app.cpl import PostureStateMachine, score_to_cpl
from app.ingestion import start_ingestion

app = FastAPI(title="ARGUS PDP - Threat Index Engine")
engine = ThreatIndexEngine()
state_machine = PostureStateMachine()
_last_reported_cpl: dict[str, int] = {}

PEP_URL = os.environ.get("ARGUS_PEP_URL", "http://localhost:8001/enforce")
N8N_CAPTURE_URL = "http://localhost:5678/webhook/capture"
N8N_VERIFY_URL = "http://localhost:5678/webhook/verify"
FORENSIC_CPL_THRESHOLD = 2


async def _enforcement_loop():
    async with httpx.AsyncClient(timeout=10) as client:
        while True:
            for asset_id in engine.all_asset_ids():
                eval_result = engine.evaluate(asset_id)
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
                            print(f"[recovery] verification PASSED for {asset_id}, de-escalating to CPL {cpl}")
                        else:
                            print(f"[recovery] verification FAILED for {asset_id}: {result.get('reasons')} - holding at CPL {cpl}")
                    except httpx.HTTPError as e:
                        print(f"[recovery] verification call failed: {e} - holding current posture (fail-closed)")

                if _last_reported_cpl.get(asset_id) != cpl:
                    state = engine.assets.get(asset_id)
                    suspect_ip = state.latest_network_src_ip() if state else None
                    try:
                        resp = await client.post(PEP_URL, json={
                            "asset_id": asset_id, "cpl": cpl, "suspect_ip": suspect_ip
                        })
                        print(f"[enforcement] CPL {cpl} for {asset_id} -> {resp.json()}")
                    except httpx.HTTPError as e:
                        print(f"[enforcement] FAILED to reach PEP: {e}")

                    if cpl <= FORENSIC_CPL_THRESHOLD:
                        try:
                            await client.post(N8N_CAPTURE_URL, json={
                                "asset_id": asset_id, "suspect_ip": suspect_ip,
                                "reason": f"escalation to CPL {cpl}"
                            })
                            print(f"[recovery] forensic capture triggered for {asset_id}")
                        except httpx.HTTPError as e:
                            print(f"[recovery] capture trigger failed: {type(e).__name__}: {e!r}")

                    _last_reported_cpl[asset_id] = cpl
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
