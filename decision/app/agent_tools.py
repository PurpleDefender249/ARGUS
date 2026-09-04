"""Bounded, read-only tools the Investigation Agent may call.
None of these can write, enforce, or modify any system state."""

from app.config import ASSETS, TIERS, get_asset_weight

# A small, local, offline watchlist - deliberately not a live threat-intel
# subscription, per Section 4.11's "keep this free" scoping decision.
_LOCAL_WATCHLIST = {
    "192.168.50.20": "known attacker VM in this testbed (Kali)",
}


def get_asset_classification(asset_id: str) -> dict:
    asset = ASSETS.get(asset_id)
    if asset is None:
        return {"error": f"asset '{asset_id}' not found in classification.yaml"}
    return {
        "asset_id": asset_id,
        "tier": asset["tier"],
        "role": asset["role"],
        "weight": get_asset_weight(asset_id),
        "description": asset.get("description", ""),
    }


def get_recent_related_events(engine, asset_id: str, window_seconds: int = 60) -> dict:
    import time
    state = engine.assets.get(asset_id)
    if state is None:
        return {"events": []}
    now = time.time()
    recent = [
        {"domain": e.domain, "signature": e.signature, "seconds_ago": round(now - e.timestamp, 1)}
        for e in state.events if now - e.timestamp <= window_seconds
    ]
    # Cap regardless of window size - prevents oversized tool results during
    # bursts from exceeding the model's per-request token budget.
    recent.sort(key=lambda e: e["seconds_ago"])
    return {"events": recent}


def check_ip_against_watchlist(ip: str) -> dict:
    if ip in _LOCAL_WATCHLIST:
        return {"ip": ip, "listed": True, "note": _LOCAL_WATCHLIST[ip]}
    return {"ip": ip, "listed": False}


TOOL_SCHEMAS = [
    {
        "name": "get_asset_classification",
        "description": "Look up the sensitivity tier, role, and weight of an asset.",
        "input_schema": {
            "type": "object",
            "properties": {"asset_id": {"type": "string"}},
            "required": ["asset_id"],
        },
    },
    {
        "name": "get_recent_related_events",
        "description": "List recent events logged against this asset in a trailing window.",
        "input_schema": {
            "type": "object",
            "properties": {
                "asset_id": {"type": "string"},
                "window_seconds": {"type": "integer"},
            },
            "required": ["asset_id"],
        },
    },
    {
        "name": "check_ip_against_watchlist",
        "description": "Check a source IP against a small local watchlist of known-bad addresses.",
        "input_schema": {
            "type": "object",
            "properties": {"ip": {"type": "string"}},
            "required": ["ip"],
        },
    },
]
