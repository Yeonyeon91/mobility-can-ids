from parser import load_can_file
from feature_extractor import BaselineBuilder
from realtime_engine import RealtimeEngine
from evaluator import evaluate_results

import pandas as pd

NORMAL_FILES = [
    "../data/Attack_free_dataset.txt"
  #  "../data/normal_run_data.txt"
]

ATTACK_FILES = [
    ("../data/DoS_attack_dataset.txt", "DoS")
    #("../data/Fuzzy_attack_dataset.txt", "Fuzzy"),
    #("../data/Impersonation_attack_dataset.txt", "Impersonation"),
    #("../data/DoS_dataset.csv", "DoS"),
    #("../data/Fuzzy_dataset.csv", "Fuzzy"),
    #("../data/gear_dataset.csv", "Gear"),
    #("../data/RPM_dataset.csv", "RPM")
]

WINDOW_SEC = 1.0

# 처음에는 일부만 테스트
MAX_NORMAL_ROWS = 20000
MAX_ATTACK_ROWS = 20000

def main():

    print("===== BUILDING BASELINE =====")

    normal_dfs = []

    for path in NORMAL_FILES:
        print(f"Loading normal file: {path}")

        df = load_can_file(path, label="Normal")

        # 정상 데이터 일부만 사용
        df = df.head(MAX_NORMAL_ROWS)

        print(f"Normal frames used: {len(df)}")

        normal_dfs.append(df)

    normal_df = pd.concat(normal_dfs, ignore_index=True)

    baseline = BaselineBuilder(
        window_sec=WINDOW_SEC
    ).build(normal_df)

    engine = RealtimeEngine(
        baseline,
        window_sec=WINDOW_SEC
    )

    all_results = []
    all_labels = []

    for attack_path, attack_label in ATTACK_FILES:

        print(f"\n===== TESTING {attack_label} =====")
        print(f"Loading attack file: {attack_path}")

        attack_df = load_can_file(
            attack_path,
            label=attack_label
        )

        # 공격 데이터 일부만 사용
        attack_df = attack_df.head(MAX_ATTACK_ROWS)

        print(f"Attack frames used: {len(attack_df)}")

        for idx, row in attack_df.iterrows():

            result = engine.process_frame(row.to_dict())

            all_results.append(result)
            all_labels.append(row["label"])

            if idx % 1000 == 0 and idx != 0:
                print(f"Processed {idx} frames...")

    metrics = evaluate_results(
        all_results,
        all_labels
    )

    print("\n===== FINAL EVALUATION =====")
    print(metrics)

if __name__ == "__main__":
    main()