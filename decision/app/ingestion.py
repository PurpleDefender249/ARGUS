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
    """Poll-based tail - simple and reliable, avoids inotify permission
    complications across the Suricata/root and Wazuh/root-group file owners."""
    if not path.exists():
        print(f"WARNING: {path} does not exist yet, ingestion for it is idle")
        return
    with open(path, "r") as f:
        f.seek(0, 2)  # start at end - only new events from here on
        while True:
            line = f.readline()
            if not line:
                await asyncio.sleep(1)
                continue
            try:
                callback(json.loads(line))
            except json.JSONDecodeError:
                continue


def _handle_suricata_line(engine: ThreatIndexEngine, raw: dict):
    if raw.get("event_type") != "alert":
        return
    S, C = map_suricata_event(raw)
    event = ThreatEvent(
        timestamp=time.time(),
        domain="network",
        signature=raw["alert"]["signature"],
        S=S, C=C,
        asset_id=DEFAULT_ASSET_ID,
    )
    engine.ingest(event)
    print(f"[network] {event.signature} S={S} C={C}")


def _handle_wazuh_line(engine: ThreatIndexEngine, raw: dict):
    if "rule" not in raw:
        return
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


async def start_ingestion(engine: ThreatIndexEngine):
    await asyncio.gather(
        _tail(SURICATA_LOG, lambda raw: _handle_suricata_line(engine, raw)),
        _tail(WAZUH_LOG, lambda raw: _handle_wazuh_line(engine, raw)),
    )
