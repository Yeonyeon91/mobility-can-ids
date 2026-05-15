from parser import load_can_file
from feature_extractor import BaselineBuilder, RealtimeFeatureExtractor
from ml_ids import MLIDS
import pandas as pd

NORMAL_PATH = "../data/Attack_free_dataset.txt"
MODEL_PATH = "../models/isolation_forest.joblib"

def make_feature_df(df, baseline):
    extractor = RealtimeFeatureExtractor(baseline, window_sec=1.0)
    rows = []
    for _, row in df.iterrows():
        rows.append(extractor.extract(row.to_dict()))
    return pd.DataFrame(rows)

def main():
    normal_df = load_can_file(NORMAL_PATH, label="Normal")
    baseline = BaselineBuilder(window_sec=1.0).build(normal_df)
    feature_df = make_feature_df(normal_df, baseline)

    ml = MLIDS(mode="isolation_forest")
    ml.train_isolation_forest(feature_df)
    ml.save(MODEL_PATH)
    print(f"ML model saved to {MODEL_PATH}")

if __name__ == "__main__":
    main()
