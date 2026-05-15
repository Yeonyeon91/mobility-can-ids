import time
import numpy as np
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report

def evaluate_results(results, true_labels):
    """IDS 결과와 실제 라벨을 비교해 성능 지표를 출력한다."""
    y_true = ["normal" if str(x).lower() in ["normal", "attack_free"] else "attack" for x in true_labels]
    y_pred = [r["status"] for r in results]

    acc = accuracy_score(y_true, y_pred)
    precision = precision_score(y_true, y_pred, pos_label="attack", zero_division=0)
    recall = recall_score(y_true, y_pred, pos_label="attack", zero_division=0)
    f1 = f1_score(y_true, y_pred, pos_label="attack", zero_division=0)

    cm = confusion_matrix(y_true, y_pred, labels=["normal", "attack"])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn + 1e-9)
    latency = np.mean([r.get("latency_ms", 0) for r in results])

    return {
        "accuracy": round(float(acc), 4),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1_score": round(float(f1), 4),
        "false_positive_rate": round(float(fpr), 4),
        "avg_detection_latency_ms": round(float(latency), 4),
        "confusion_matrix": {
            "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)
        }
    }
