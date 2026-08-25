import subprocess
import json
import time
from pathlib import Path
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="ARGUS Forensics Service")

EVIDENCE_ROOT = Path(__file__).resolve().parent.parent / "evidence"
EVIDENCE_ROOT.mkdir(parents=True, exist_ok=True)


class CaptureRequest(BaseModel):
    asset_id: str
    suspect_ip: str | None = None
    reason: str = "escalation"


@app.post("/capture")
def capture(req: CaptureRequest):
    timestamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    case_dir = EVIDENCE_ROOT / f"{timestamp}_{req.asset_id}"
    case_dir.mkdir(parents=True, exist_ok=True)

    manifest = {
        "asset_id": req.asset_id,
        "suspect_ip": req.suspect_ip,
        "reason": req.reason,
        "captured_at": timestamp,
        "files": [],
    }

    # Process snapshot
    ps_out = case_dir / "processes.txt"
    ps_out.write_text(subprocess.run(["ps", "auxf"], capture_output=True, text=True).stdout)
    manifest["files"].append(str(ps_out.name))

    # Active connections snapshot
    ss_out = case_dir / "connections.txt"
    ss_out.write_text(subprocess.run(["ss", "-tunap"], capture_output=True, text=True).stdout)
    manifest["files"].append(str(ss_out.name))

    # Short, bounded packet capture focused on the suspect IP if known
    pcap_out = case_dir / "capture.pcap"
    filt = f"host {req.suspect_ip}" if req.suspect_ip else ""
    subprocess.run(
        ["timeout", "10", "tcpdump", "-i", "ens34", "-w", str(pcap_out)] +
        (filt.split() if filt else []),
        capture_output=True
    )
    manifest["files"].append(str(pcap_out.name))

    manifest_path = case_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    # Make the whole case directory read-only, then flag files immutable (WORM emulation)
    for f in case_dir.iterdir():
        subprocess.run(["chattr", "+i", str(f)])

    return {"status": "captured", "case_dir": str(case_dir), "manifest": manifest}


@app.get("/cases")
def cases():
    return {"cases": [d.name for d in EVIDENCE_ROOT.iterdir() if d.is_dir()]}
