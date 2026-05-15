import math
import time
import numpy as np
import pandas as pd
from collections import defaultdict, deque

def payload_entropy(payload_bytes):
    """payload byte 분포의 엔트로피를 계산한다."""
    values, counts = np.unique(payload_bytes, return_counts=True)
    probs = counts / counts.sum()
    return float(-np.sum(probs * np.log2(probs + 1e-12)))

def hamming_distance_bytes(a, b):
    """이전 payload와 현재 payload의 bit 단위 Hamming distance."""
    if a is None:
        return 0
    return int(sum(bin(int(x) ^ int(y)).count("1") for x, y in zip(a, b)))

class BaselineBuilder:
    """정상 데이터에서 CAN ID 목록, 주기, 빈도, payload 변화량 기준선을 만든다."""

    def __init__(self, window_sec=1.0):
        self.window_sec = window_sec

    def build(self, normal_df: pd.DataFrame) -> dict:
        normal_df = normal_df.sort_values("timestamp").reset_index(drop=True)
        baseline = {
            "known_ids": sorted(normal_df["can_id"].unique().tolist()),
            "id_stats": {},
            "global": {}
        }

        duration = max(normal_df["timestamp"].max() - normal_df["timestamp"].min(), 1e-6)
        baseline["global"]["avg_bus_load"] = len(normal_df) / duration
        baseline["global"]["max_bus_load"] = baseline["global"]["avg_bus_load"] * 3

        for can_id, g in normal_df.groupby("can_id"):
            g = g.sort_values("timestamp")
            ts = g["timestamp"].values
            iat = np.diff(ts) if len(ts) > 1 else np.array([1.0])

            payload_cols = [f"byte_{i}" for i in range(8)]
            payloads = g[payload_cols].values

            hd = []
            prev = None
            for p in payloads:
                hd.append(hamming_distance_bytes(prev, p))
                prev = p

            freq_per_sec = len(g) / duration

            baseline["id_stats"][can_id] = {
                "mean_iat": float(np.mean(iat)),
                "std_iat": float(np.std(iat) + 1e-6),
                "min_iat": float(max(np.percentile(iat, 1), 1e-6)),
                "max_freq_per_sec": float(max(freq_per_sec * 3, 10)),
                "mean_hamming": float(np.mean(hd)),
                "std_hamming": float(np.std(hd) + 1e-6),
                "mean_entropy": float(np.mean([payload_entropy(p) for p in payloads])),
                "std_entropy": float(np.std([payload_entropy(p) for p in payloads]) + 1e-6),
                "payload_mean": float(np.mean(payloads)),
                "payload_std": float(np.std(payloads) + 1e-6),
            }
        return baseline

class RealtimeFeatureExtractor:
    """Sliding window 기반 실시간 feature extractor."""

    def __init__(self, baseline: dict, window_sec=1.0, max_frames=5000):
        self.baseline = baseline
        self.window_sec = window_sec
        self.frames = deque(maxlen=max_frames)
        self.last_timestamp_by_id = {}
        self.last_payload_by_id = {}

    def extract(self, frame: dict) -> dict:
        start = time.perf_counter()

        timestamp = float(frame["timestamp"])
        can_id = str(frame["can_id"]).lower().zfill(4)
        payload = np.array([int(frame.get(f"byte_{i}", 0)) for i in range(8)])
        dlc = int(frame.get("dlc", 8))

        self.frames.append({**frame, "timestamp": timestamp, "can_id": can_id})

        while self.frames and timestamp - float(self.frames[0]["timestamp"]) > self.window_sec:
            self.frames.popleft()

        window_df = pd.DataFrame(list(self.frames))
        id_count = int((window_df["can_id"] == can_id).sum()) if not window_df.empty else 1
        id_frequency_per_window = id_count / self.window_sec
        unique_id_count = int(window_df["can_id"].nunique()) if not window_df.empty else 1
        bus_load = len(window_df) / self.window_sec

        last_ts = self.last_timestamp_by_id.get(can_id)
        inter_arrival_time = timestamp - last_ts if last_ts is not None else None

        stats = self.baseline.get("id_stats", {}).get(can_id, {})
        mean_iat = stats.get("mean_iat", None)
        if inter_arrival_time is not None and mean_iat:
            period_deviation = abs(inter_arrival_time - mean_iat) / (mean_iat + 1e-6)
        else:
            period_deviation = 0.0

        last_payload = self.last_payload_by_id.get(can_id)
        hamming = hamming_distance_bytes(last_payload, payload)

        self.last_timestamp_by_id[can_id] = timestamp
        self.last_payload_by_id[can_id] = payload

        latency_ms = (time.perf_counter() - start) * 1000

        return {
            "timestamp": timestamp,
            "can_id": can_id,
            "dlc": dlc,
            "payload_bytes": payload.tolist(),
            "id_frequency_per_window": float(id_frequency_per_window),
            "inter_arrival_time": None if inter_arrival_time is None else float(inter_arrival_time),
            "period_deviation": float(period_deviation),
            "payload_entropy": payload_entropy(payload),
            "payload_hamming_distance": int(hamming),
            "payload_mean": float(np.mean(payload)),
            "payload_std": float(np.std(payload)),
            "unique_id_count": unique_id_count,
            "bus_load": float(bus_load),
            "label": frame.get("label", "unknown"),
            "feature_latency_ms": latency_ms
        }
