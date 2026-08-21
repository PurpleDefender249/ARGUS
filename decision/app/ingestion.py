import json
import time
import asyncio
from pathlib import Path
from app.threat_index import ThreatEvent, ThreatIndexEngine
from app.severity_table import map_suricata_event, map_wazuh_event
from app.config import DEFAULT_ASSET_ID

SURICATA_LOG = Path("/var/log/suricata/eve.json")
WAZUH_LOG = Path("/var/ossec/logs/alerts/alerts.json")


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


def _handle_suricata_line(engine: ThreatIndexEngine, raw: dict):
    if raw.get("event_type") != "alert":
        return
    try:
        S, C = map_suricata_event(raw)
        event = ThreatEvent(
            timestamp=time.time(),
            domain="network",
            signature=raw["alert"]["signature"],
            S=S, C=C,
            asset_id=DEFAULT_ASSET_ID,
            src_ip=raw.get("src_ip") if raw.get("direction") == "to_server" else None,
        )
        engine.ingest(event)
        print(f"[network] {event.signature} S={S} C={C}")
    except Exception as e:
        print(f"[ERROR] _handle_suricata_line crashed on: {raw.get('event_type')} - {type(e).__name__}: {e}")


def _handle_wazuh_line(engine: ThreatIndexEngine, raw: dict):
    if "rule" not in raw:
        return
    try:
        S, C = map_wazuh_event(raw)
        event = ThreatEvent(
            timestamp=time.time(),
            domain="host",
            signature=raw["rule"]["description"],
            S=S, C=C,
            asset_id=DEFAULT_ASSET_ID,
        )
        engine.ingest(event)
        print(f"[host] {event.signature} S={S:.1f} C={C}")
    except Exception as e:
        print(f"[ERROR] _handle_wazuh_line crashed on: {raw.get('rule')} - {type(e).__name__}: {e}")


async def start_ingestion(engine: ThreatIndexEngine):
    await asyncio.gather(
        _tail(SURICATA_LOG, lambda raw: _handle_suricata_line(engine, raw)),
        _tail(WAZUH_LOG, lambda raw: _handle_wazuh_line(engine, raw)),
    )
