import subprocess
from pathlib import Path
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="ARGUS Network PEP (Cilium/eBPF host firewall)")

ENFORCEMENT_CPL_THRESHOLD = 2
POLICY_DIR = Path(__file__).parent / "policies"
TEMPLATE = (POLICY_DIR / "block-template.yaml").read_text()

CONTROL_PLANE_PROTECTED_IPS = {"192.168.50.10"}
CONTROL_PLANE_PROTECTED_UNTIL_CPL = 1


class EnforceRequest(BaseModel):
    asset_id: str
    cpl: int
    suspect_ip: str | None = None


def _slug(ip: str) -> str:
    return ip.replace(".", "-")


def _policy_name(ip: str) -> str:
    return f"argus-block-{_slug(ip)}"


def _add_block(ip: str):
    manifest = TEMPLATE.replace("{IP_SLUG}", _slug(ip)).replace("{IP}", ip)
    subprocess.run(
        ["kubectl", "apply", "-f", "-"],
        input=manifest, text=True, check=True
    )


def _remove_block(ip: str):
    subprocess.run(
        ["kubectl", "delete", "ciliumclusterwidenetworkpolicy", _policy_name(ip),
         "--ignore-not-found=true"],
        check=True
    )


@app.post("/enforce")
def enforce(req: EnforceRequest):
    if (req.suspect_ip in CONTROL_PLANE_PROTECTED_IPS
            and req.cpl > CONTROL_PLANE_PROTECTED_UNTIL_CPL):
        return {"asset_id": req.asset_id, "cpl": req.cpl,
                "action": f"REFUSED - {req.suspect_ip} is control-plane protected until CPL {CONTROL_PLANE_PROTECTED_UNTIL_CPL}"}

    if req.cpl <= ENFORCEMENT_CPL_THRESHOLD and req.suspect_ip:
        _add_block(req.suspect_ip)
        action = f"blocked {req.suspect_ip} (Cilium host firewall)"
    elif req.suspect_ip:
        _remove_block(req.suspect_ip)
        action = f"cleared any block on {req.suspect_ip} (Cilium host firewall)"
    else:
        action = "no-op (no suspect IP known yet)"
    return {"asset_id": req.asset_id, "cpl": req.cpl, "action": action}


@app.get("/rules")
def rules():
    result = subprocess.run(
        ["kubectl", "get", "ciliumclusterwidenetworkpolicy", "-o", "wide"],
        capture_output=True, text=True
    )
    return {"raw": result.stdout}
