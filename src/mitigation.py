from collections import defaultdict
import time

class MitigationEngine:
    """탐지 결과에 따라 drop, rate-limit, isolation 상태를 결정한다."""

    def __init__(self):
        self.blocked_ids = set()
        self.rate_limited_ids = defaultdict(float)
        self.ecu_isolation = False

    def decide(self, can_id: str, status: str, attack_type: str, risk_score: float, reasons: list) -> str:
        if status != "attack":
            return "allow"

        if "Unknown CAN ID" in reasons:
            self.blocked_ids.add(can_id)
            return "drop_unknown_id"

        if attack_type in ["DoS", "Flooding"] or risk_score >= 0.85:
            self.rate_limited_ids[can_id] = time.time()
            return "rate_limit"

        if risk_score >= 0.95:
            self.ecu_isolation = True
            return "ecu_isolation"

        return "drop_frame"

    def is_allowed(self, can_id: str) -> bool:
        if can_id in self.blocked_ids:
            return False
        return True
