import asyncio
from fastapi import FastAPI
from app.threat_index import ThreatIndexEngine
from app.cpl import PostureStateMachine
from app.ingestion import start_ingestion

app = FastAPI(title="ARGUS PDP - Threat Index Engine")
engine = ThreatIndexEngine()
state_machine = PostureStateMachine()


@app.on_event("startup")
async def startup():
    asyncio.create_task(start_ingestion(engine))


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
