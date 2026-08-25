import hashlib
import json
import subprocess
from pathlib import Path
from fastapi import FastAPI
from pydantic import BaseModel
import httpx

app = FastAPI(title="ARGUS Verification Service")

PDP_STATUS_URL = "http://localhost:8000/status"
BASELINE_PATH = Path.home() / "argus" / "recovery" / "integrity_baseline.json"

WATCHED_FILES = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/usr/bin/suricata",
]


def _hash_file(path: str) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except Exception:
        return None


@app.post("/baseline")
def create_baseline():
    """Run once, when the system is known-clean, to establish the reference hashes."""
    baseline = {f: _hash_file(f) for f in WATCHED_FILES}
    BASELINE_PATH.write_text(json.dumps(baseline, indent=2))
    return {"status": "baseline created", "baseline": baseline}


class VerifyRequest(BaseModel):
    asset_id: str


@app.post("/verify")
async def verify(req: VerifyRequest):
    reasons = []
    passed = True

    # Check 1: integrity of watched files against baseline
    if not BASELINE_PATH.exists():
        reasons.append("no baseline established - run POST /baseline first")
        passed = False
    else:
        baseline = json.loads(BASELINE_PATH.read_text())
        for f, expected in baseline.items():
            current = _hash_file(f)
            if current != expected:
                passed = False
                reasons.append(f"integrity check failed: {f} hash changed")

    # Check 2: ask the PDP if there's still an active threat indicator
    async with httpx.AsyncClient(timeout=5) as client:
        try:
            resp = await client.get(PDP_STATUS_URL)
            status = resp.json().get(req.asset_id, {})
            if status.get("corroborated"):
                passed = False
                reasons.append("PDP reports corroborated threat still active")
            if status.get("threat_index", 0) > 20:
                passed = False
                reasons.append(f"threat_index still elevated: {status.get('threat_index')}")
        except httpx.HTTPError as e:
            passed = False
            reasons.append(f"could not reach PDP: {e}")

    return {"asset_id": req.asset_id, "passed": passed, "reasons": reasons}
