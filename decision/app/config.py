import yaml
from pathlib import Path

# Locate relative to this file's position (app/config.py -> decision/ -> argus/),
# not Path.home() - which resolves to /root under sudo, not the real user's home,
# and would also break once this runs inside a container in Phase 5.
DATA_LAYER = Path(__file__).resolve().parent.parent.parent / "data-layer"

with open(DATA_LAYER / "classification.yaml") as f:
    _classification = yaml.safe_load(f)

with open(DATA_LAYER / "dependency-map.yaml") as f:
    _dependency_map = yaml.safe_load(f)

TIERS = _classification["tiers"]
ASSETS = _classification["assets"]

# Fallback for events that don't yet map to a named testbed asset
# (real per-container mapping arrives in Phase 9 once those assets exist).
DEFAULT_ASSET_ID = "argus-host"
DEFAULT_TIER_WEIGHT = TIERS["internal"]["weight"]

# Maps observable network destinations to real asset_ids from
# classification.yaml. Falls back to DEFAULT_ASSET_ID (the host itself)
# for anything unmatched - e.g. host-level Wazuh events, or traffic to
# services not yet mapped here.
_ASSET_NETWORK_MAP = {
    ("192.168.50.10", 8080): "web-frontend",   # external-facing, pre-NAT
    "172.30.0.10": "web-frontend",             # internal bridge address
    "172.30.0.20": "customer-database",
}

def resolve_asset_id(dest_ip: str | None, dest_port: int | None) -> str:
    if dest_ip is None:
        return DEFAULT_ASSET_ID
    if (dest_ip, dest_port) in _ASSET_NETWORK_MAP:
        return _ASSET_NETWORK_MAP[(dest_ip, dest_port)]
    if dest_ip in _ASSET_NETWORK_MAP:
        return _ASSET_NETWORK_MAP[dest_ip]
    return DEFAULT_ASSET_ID

def get_asset_weight(asset_id: str) -> int:
    """Return V_i for a given asset, falling back to the internal tier weight."""
    asset = ASSETS.get(asset_id)
    if asset is None:
        return DEFAULT_TIER_WEIGHT
    return TIERS[asset["tier"]]["weight"]


def is_control_plane(asset_id: str) -> bool:
    asset = ASSETS.get(asset_id)
    return asset is not None and asset.get("role") == "control-plane"
