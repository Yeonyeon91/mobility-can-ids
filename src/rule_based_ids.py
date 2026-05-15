from mitigation import MitigationEngine

class RuleBasedIDS:
    """정상 baseline과 실시간 feature를 비교해 공격 여부를 판단한다."""

    def __init__(self, baseline: dict):
        self.baseline = baseline
        self.mitigator = MitigationEngine()

    def detect(self, features: dict) -> dict:
        can_id = features["can_id"]
        reasons = []
        attack_type = "Unknown"
        risk = 0.0

        known_ids = set(self.baseline.get("known_ids", []))
        stats = self.baseline.get("id_stats", {}).get(can_id, {})
        global_stats = self.baseline.get("global", {})

        if can_id not in known_ids:
            reasons.append("Unknown CAN ID")
            attack_type = "Fuzzy"
            risk += 0.55

        max_freq = stats.get("max_freq_per_sec", 50)
        if features["id_frequency_per_window"] > max_freq:
            reasons.append("ID frequency exceeded threshold")
            attack_type = "DoS"
            risk += 0.35

        min_iat = stats.get("min_iat", 0.0001)
        iat = features.get("inter_arrival_time")
        if iat is not None and iat < min_iat * 0.5:
            reasons.append("Inter-arrival time too short")
            attack_type = "DoS"
            risk += 0.30

        if features["period_deviation"] > 3.0:
            reasons.append("CAN ID periodicity broken")
            if attack_type == "Unknown":
                attack_type = "Impersonation"
            risk += 0.20

        mean_entropy = stats.get("mean_entropy", 0)
        std_entropy = stats.get("std_entropy", 1)
        if abs(features["payload_entropy"] - mean_entropy) > 4 * std_entropy:
            reasons.append("Payload entropy abnormal")
            if attack_type == "Unknown":
                attack_type = "Fuzzy"
            risk += 0.20

        mean_hd = stats.get("mean_hamming", 0)
        std_hd = stats.get("std_hamming", 1)
        if features["payload_hamming_distance"] > mean_hd + 5 * std_hd:
            reasons.append("Payload hamming distance changed rapidly")
            if attack_type == "Unknown":
                attack_type = "Spoofing"
            risk += 0.20

        max_bus_load = global_stats.get("max_bus_load", 3000)
        if features["bus_load"] > max_bus_load:
            reasons.append("Bus load increased abnormally")
            attack_type = "DoS"
            risk += 0.25

        # 데이터셋별 특수 공격은 label이 없을 때 완벽히 구분하기 어렵다.
        # 실제 프로젝트에서는 ID별 byte 의미를 알면 RPM/Gear 해석식을 넣는다.
        payload = features["payload_bytes"]
        if max(payload) > 250 and features["payload_hamming_distance"] > 20:
            reasons.append("Vehicle signal value changed abnormally")
            if attack_type == "Unknown":
                attack_type = "RPM/Gear attack"
            risk += 0.15

        risk = min(risk, 1.0)
        status = "attack" if risk >= 0.35 else "normal"
        if status == "normal":
            attack_type = "Normal"
            reasons = ["No abnormal rule triggered"]

        action = self.mitigator.decide(can_id, status, attack_type, risk, reasons)

        return {
            "timestamp": features["timestamp"],
            "can_id": can_id,
            "status": status,
            "attack_type": attack_type,
            "risk_score": round(risk, 3),
            "reason": reasons,
            "mitigation_action": action,
            "latency_ms": round(features.get("feature_latency_ms", 0), 3)
        }
