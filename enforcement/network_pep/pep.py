import subprocess
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="ARGUS Network PEP (nftables)")

TABLE = "inet argus_enforcement"
CHAIN = "input"
ENFORCEMENT_CPL_THRESHOLD = 2  # CPL <= this triggers a block


class EnforceRequest(BaseModel):
    asset_id: str
    cpl: int
    suspect_ip: str | None = None


def _rule_exists(ip: str) -> bool:
    result = subprocess.run(
        ["nft", "-a", "list", "chain", *TABLE.split(), CHAIN],
        capture_output=True, text=True
    )
    return ip in result.stdout


def _add_block(ip: str):
    if _rule_exists(ip):
        return  # idempotent - don't stack duplicate rules
    subprocess.run(
        ["nft", "add", "rule", *TABLE.split(), CHAIN,
         "ip", "saddr", ip, "drop"],
        check=True
    )


def _remove_block(ip: str):
    # find the handle for this specific rule, then delete by handle
    result = subprocess.run(
        ["nft", "-a", "list", "chain", *TABLE.split(), CHAIN],
        capture_output=True, text=True
    )
    for line in result.stdout.splitlines():
        if ip in line and "handle" in line:
            handle = line.strip().split("handle")[-1].strip()
            subprocess.run(
                ["nft", "delete", "rule", *TABLE.split(), CHAIN, "handle", handle],
                check=True
            )


@app.post("/enforce")
def enforce(req: EnforceRequest):
    if req.cpl <= ENFORCEMENT_CPL_THRESHOLD and req.suspect_ip:
        _add_block(req.suspect_ip)
        action = f"blocked {req.suspect_ip}"
    elif req.suspect_ip:
        _remove_block(req.suspect_ip)
        action = f"cleared any block on {req.suspect_ip}"
    else:
        action = "no-op (no suspect IP known yet)"

    return {"asset_id": req.asset_id, "cpl": req.cpl, "action": action}


@app.get("/rules")
def rules():
    result = subprocess.run(
        ["nft", "-a", "list", "chain", *TABLE.split(), CHAIN],
        capture_output=True, text=True
    )
    return {"raw": result.stdout}
