import json
import time
import asyncio
from pathlib import Path
from app.threat_index import ThreatEvent, ThreatIndexEngine
from app.severity_table import map_suricata_event, map_wazuh_event
from app.config import DEFAULT_ASSET_ID
from app.config import resolve_asset_id
from app.event_log import log_event

SURICATA_LOG = Path("/var/log/suricata/eve.json")
WAZUH_LOG = Path("/var/ossec/logs/alerts/alerts.json")

# Per-asset set of signatures already seen - drives the Phase 8 novelty
# trigger for the Investigation Agent (Section 4.11).
_seen_signatures: dict[str, set[str]] = {}
import asyncio as _asyncio
_investigation_lock = _asyncio.Lock()

# Well-understood routine events - never worth an agent call, regardless
# of novelty. Keeps agent invocations reserved for genuinely unusual events.
_ROUTINE_SIGNATURES_SUBSTR = [
    "PAM: Login session", "sshd: authentication success",
    "Listened ports status",
    "SURICATA ",  # Suricata's own decoder/protocol-anomaly events, not attacker signatures
]


async def _tail(path: Path, callback):
    if not path.exists():
        print(f"WARNING: {path} does not exist yet, ingestion for it is idle")
        return
    with open(path, "r") as f:
        f.seek(0, 2)
        idle_cycles = 0
        while True:
            pos_before = f.tell()
            line = f.readline()
            if not line:
                idle_cycles += 1
                if idle_cycles % 30 == 0:
                    actual_size = path.stat().st_size
                    print(f"[tail:{path.name}] idle, file_pos={pos_before}, actual_file_size={actual_size}")
                await asyncio.sleep(1)
                continue
            idle_cycles = 0
            try:
                callback(json.loads(line))
            except json.JSONDecodeError:
                continue
            except Exception as e:
                print(f"[ERROR] callback crashed: {type(e).__name__}: {e}")
                continue


def _is_novel(asset_id: str, signature: str) -> bool:
    seen = _seen_signatures.setdefault(asset_id, set())
    novel = signature not in seen
    seen.add(signature)
    if any(s in signature for s in _ROUTINE_SIGNATURES_SUBSTR):
        return False
    return novel


def _schedule_investigation(loop, engine, asset_id, signature, domain, src_ip):
    asyncio.run_coroutine_threadsafe(
        _investigate_and_adjust(engine, asset_id, signature, domain, src_ip),
        loop,
    )


async def _investigate_and_adjust(engine, asset_id, signature, domain, src_ip):
    from app.agent import investigate
    async with _investigation_lock:
        loop = asyncio.get_running_loop()
        verdict = await loop.run_in_executor(None, investigate, engine, asset_id, signature, domain, src_ip)
        await asyncio.sleep(1)

    label = verdict.get("verdict", "Insufficient Context")
    S = verdict.get("suggested_S", 3.0)
    C = verdict.get("suggested_C", 0.3)

    log_event("agent_verdict", f"AI Investigation Assistant verdict for {asset_id}/{signature}: {label}", asset_id, None, {"signature": signature, "S": S, "C": C})

    if label == "Insufficient Context":
        print(f"[agent] holding - no corrective event added for {signature}")
        return

    corrective_event = ThreatEvent(
        timestamp=time.time(), domain="agent",
        signature=f"[agent-reviewed] {signature} -> {label}",
        S=S, C=C, asset_id=asset_id, src_ip=src_ip,
    )
    engine.ingest(corrective_event)
    print(f"[agent] corrective event added: {label}, S={S}, C={C}")


def _handle_suricata_line(engine: ThreatIndexEngine, raw: dict, loop):
    if raw.get("event_type") != "alert":
        return
    try:
        signature = raw["alert"]["signature"]
        dest_ip = raw.get("dest_ip")
        dest_port = raw.get("dest_port")
        asset_id = resolve_asset_id(dest_ip, dest_port)
        is_novel = _is_novel(asset_id, signature)

        S, C = map_suricata_event(raw)
        src_ip = raw.get("src_ip") if raw.get("direction") == "to_server" else None

        event = ThreatEvent(
            timestamp=time.time(),
            domain="network",
            signature=signature,
            S=S, C=C,
            asset_id=asset_id,
            src_ip=src_ip,
        )
        engine.ingest(event)
        print(f"[network] {signature} S={S} C={C}" + (" [NOVEL - investigating]" if is_novel else ""))

        if is_novel:
            _schedule_investigation(loop, engine, asset_id, signature, "network", src_ip)
    except Exception as e:
        print(f"[ERROR] _handle_suricata_line crashed on: {raw.get('event_type')} - {type(e).__name__}: {e}")


def _handle_wazuh_line(engine: ThreatIndexEngine, raw: dict, loop):
    if "rule" not in raw:
        return
    try:
        signature = raw["rule"]["description"]
        asset_id = DEFAULT_ASSET_ID
        is_novel = _is_novel(asset_id, signature)

        S, C = map_wazuh_event(raw)

        event = ThreatEvent(
            timestamp=time.time(),
            domain="host",
            signature=signature,
            S=S, C=C,
            asset_id=asset_id,
        )
        engine.ingest(event)
        print(f"[host] {signature} S={S:.1f} C={C}" + (" [NOVEL - investigating]" if is_novel else ""))

        if is_novel:
            _schedule_investigation(loop, engine, asset_id, signature, "host", None)
    except Exception as e:
        print(f"[ERROR] _handle_wazuh_line crashed on: {raw.get('rule')} - {type(e).__name__}: {e}")


async def start_ingestion(engine: ThreatIndexEngine):
    loop = asyncio.get_running_loop()
    await asyncio.gather(
        _tail(SURICATA_LOG, lambda raw: _handle_suricata_line(engine, raw, loop)),
        _tail(WAZUH_LOG, lambda raw: _handle_wazuh_line(engine, raw, loop)),
    )
