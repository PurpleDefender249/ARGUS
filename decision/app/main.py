import os
import asyncio
import httpx
from fastapi import FastAPI
from app.threat_index import ThreatIndexEngine
from app.cpl import PostureStateMachine
from app.ingestion import start_ingestion

app = FastAPI(title="ARGUS PDP - Threat Index Engine")
engine = ThreatIndexEngine()
state_machine = PostureStateMachine()
_last_reported_cpl: dict[str, int] = {}

PEP_URL = os.environ.get("ARGUS_PEP_URL", "http://localhost:8001/enforce")


async def _enforcement_loop():
    async with httpx.AsyncClient(timeout=5) as client:
        while True:
            import time
            now = time.time()
            for asset_id in engine.all_asset_ids():
                eval_result = engine.evaluate(asset_id)
                cpl = state_machine.evaluate(
                    asset_id, eval_result["score"], eval_result["corroborated"]
                )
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
    import time
    now = time.time()
    result = {}
    for asset_id in engine.all_asset_ids():
        eval_result = engine.evaluate(asset_id)
        cpl = state_machine.evaluate(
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
