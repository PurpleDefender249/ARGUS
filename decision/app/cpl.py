import time

CPL_THRESHOLDS = [
    (80, 100, 1),
    (60, 80, 2),
    (40, 60, 3),
    (20, 40, 4),
    (0, 20, 5),
]

STABILIZATION_WINDOW = 45  # seconds - min dwell before de-escalating (Sec 4.4)


def score_to_cpl(score: float) -> int:
    for low, high, cpl in CPL_THRESHOLDS:
        if low <= score < high or (cpl == 1 and score >= 80):
            return cpl
    return 5


class PostureStateMachine:
    def __init__(self):
        self.posture: dict[str, int] = {}
        self.last_change: dict[str, float] = {}

    def evaluate(self, asset_id: str, score: float, corroborated: bool) -> int:
        now = time.time()
        current = self.posture.get(asset_id, 5)
        target = score_to_cpl(score)

        if target < current:
            # Escalation (lower CPL number = more severe) requires corroboration
            if not corroborated:
                return current
            self.posture[asset_id] = target
            self.last_change[asset_id] = now
            return target

        if target > current:
            # De-escalation: must respect the stabilization window
            last = self.last_change.get(asset_id, 0)
            if now - last < STABILIZATION_WINDOW:
                return current
            self.posture[asset_id] = target
            self.last_change[asset_id] = now
            return target

        return current
