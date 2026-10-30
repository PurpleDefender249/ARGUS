import time
import math
from dataclasses import dataclass, field
from app.config import get_asset_weight

# Tunable constants (reference starting values, per Section 4.4 - to be
# empirically refined once real attack scenarios exist in Phase 9)
GAMMA = 0.05          # decay constant
LAMBDA = 0.8          # velocity sensitivity
TRAILING_WINDOW = 30  # seconds, for velocity + corroboration
SIGNATURE_CAP = 3     # Phase 9b tuning: max contributions per signature,
                      # so a burst of N identical alerts (e.g. one custom
                      # rule firing 38x from a single scan) counts as a
                      # handful of detections, not N independent ones.
VELOCITY_CAP = 20     # Phase 9b tuning: cap on recent-event count used in
                      # the velocity boost, so rapid bursts amplify the
                      # index without multiplying it without bound.


@dataclass
class ThreatEvent:
    timestamp: float
    domain: str        # "network" or "host" - this is what corroboration checks
    signature: str
    S: float
    C: float
    asset_id: str
    src_ip: str | None = None

    def contribution(self, now: float) -> float:
        V = get_asset_weight(self.asset_id)
        base = self.S * self.C * V
        age = now - self.timestamp
        return base * math.exp(-GAMMA * age)


@dataclass
class AssetState:
    events: list = field(default_factory=list)

    def add_event(self, event: ThreatEvent):
        self.events.append(event)

    def prune(self, now: float, max_age: float = 600):
        # Drop events old enough their contribution is negligible either way
        self.events = [e for e in self.events if now - e.timestamp < max_age]

    def score(self, now: float) -> float:
        # Dedup: keep only the SIGNATURE_CAP strongest contributions per
        # signature so repeated identical alerts can't saturate the index.
        per_sig: dict[str, list[float]] = {}
        recent = 0
        for e in self.events:
            if now - e.timestamp >= 600:
                continue
            per_sig.setdefault(e.signature, []).append(e.contribution(now))
            if 0 < now - e.timestamp <= TRAILING_WINDOW:
                recent += 1
        raw = sum(
            sum(sorted(contribs, reverse=True)[:SIGNATURE_CAP])
            for contribs in per_sig.values()
        )
        recent = min(recent, VELOCITY_CAP)
        velocity_boost = 1 + LAMBDA * (recent / TRAILING_WINDOW)
        return min(100.0, raw * velocity_boost)

    def corroborated(self, now: float) -> bool:
        recent = [e for e in self.events if now - e.timestamp <= TRAILING_WINDOW]
        domains = {e.domain for e in recent}
        return len(domains) >= 2

    def latest_network_src_ip(self) -> str | None:
        network_events = [e for e in self.events if e.domain == "network" and e.src_ip]
        if not network_events:
            return None
        return max(network_events, key=lambda e: e.timestamp).src_ip


class ThreatIndexEngine:
    def __init__(self):
        self.assets: dict[str, AssetState] = {}

    def ingest(self, event: ThreatEvent):
        state = self.assets.setdefault(event.asset_id, AssetState())
        state.add_event(event)

    def evaluate(self, asset_id: str) -> dict:
        now = time.time()
        state = self.assets.get(asset_id)
        if state is None:
            return {"score": 0.0, "corroborated": False}
        state.prune(now)
        return {
            "score": round(state.score(now), 2),
            "corroborated": state.corroborated(now),
        }

    def all_asset_ids(self) -> list[str]:
        return list(self.assets.keys())
