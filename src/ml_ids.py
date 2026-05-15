import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report

FEATURE_COLUMNS = [
    "dlc", "id_frequency_per_window", "inter_arrival_time", "period_deviation",
    "payload_entropy", "payload_hamming_distance", "payload_mean",
    "payload_std", "unique_id_count", "bus_load"
]

class MLIDS:
    """Isolation Forest 또는 Random Forest 기반 IDS."""

    def __init__(self, mode="isolation_forest"):
        self.mode = mode
        self.model = None
        self.encoder = LabelEncoder()

    def _prepare_x(self, df: pd.DataFrame):
        x = df.copy()
        for c in FEATURE_COLUMNS:
            if c not in x.columns:
                x[c] = 0
        x = x[FEATURE_COLUMNS].fillna(0)
        return x

    def train_isolation_forest(self, normal_feature_df: pd.DataFrame):
        x = self._prepare_x(normal_feature_df)
        self.model = IsolationForest(n_estimators=100, contamination=0.03, random_state=42)
        self.model.fit(x)

    def train_random_forest(self, feature_df: pd.DataFrame):
        x = self._prepare_x(feature_df)
        y = self.encoder.fit_transform(feature_df["label"].fillna("Normal"))
        self.model = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42, n_jobs=-1)
        self.model.fit(x, y)

    def predict(self, feature: dict):
        x = self._prepare_x(pd.DataFrame([feature]))

        if self.mode == "isolation_forest":
            pred = self.model.predict(x)[0]
            score = -float(self.model.score_samples(x)[0])
            return {
                "ml_status": "attack" if pred == -1 else "normal",
                "ml_attack_type": "Anomaly" if pred == -1 else "Normal",
                "ml_score": score
            }

        pred = self.model.predict(x)[0]
        proba = max(self.model.predict_proba(x)[0])
        label = self.encoder.inverse_transform([pred])[0]
        return {
            "ml_status": "normal" if label.lower() == "normal" else "attack",
            "ml_attack_type": label,
            "ml_score": float(proba)
        }

    def save(self, path: str):
        joblib.dump({"mode": self.mode, "model": self.model, "encoder": self.encoder}, path)

    def load(self, path: str):
        obj = joblib.load(path)
        self.mode = obj["mode"]
        self.model = obj["model"]
        self.encoder = obj["encoder"]
