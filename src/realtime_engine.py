import json
import time
from parser import load_can_file
from feature_extractor import BaselineBuilder, RealtimeFeatureExtractor
from rule_based_ids import RuleBasedIDS

class RealtimeEngine:
    """파일 로그를 실시간 CAN stream처럼 한 줄씩 처리하는 엔진."""

    def __init__(self, baseline: dict, window_sec=1.0):
        self.extractor = RealtimeFeatureExtractor(baseline, window_sec=window_sec)
        self.ids = RuleBasedIDS(baseline)

    def process_frame(self, frame: dict) -> dict:
        start = time.perf_counter()
        features = self.extractor.extract(frame)
        result = self.ids.detect(features)
        result["latency_ms"] = round((time.perf_counter() - start) * 1000, 3)
        return result

    def stream_dataframe(self, df, sleep_sec=0.0):
        for _, row in df.iterrows():
            result = self.process_frame(row.to_dict())
            yield result
            if sleep_sec > 0:
                time.sleep(sleep_sec)

def build_engine_from_normal(normal_path: str, normal_label="Normal", window_sec=1.0):
    normal_df = load_can_file(normal_path, label=normal_label)
    baseline = BaselineBuilder(window_sec=window_sec).build(normal_df)
    return RealtimeEngine(baseline, window_sec=window_sec), baseline
