import re
import pandas as pd
from pathlib import Path

TXT_PATTERN = re.compile(
    r"Timestamp:\s*(?P<timestamp>\d+\.\d+)\s+ID:\s*(?P<can_id>[0-9A-Fa-f]+)\s+.*?DLC:\s*(?P<dlc>\d+)\s+(?P<payload>(?:[0-9A-Fa-f]{2}\s*)+)"
)

def parse_txt_log(path: str, label: str = "unknown") -> pd.DataFrame:
    """교수님 제공 txt 형식 CAN 로그를 DataFrame으로 변환한다."""
    rows = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = TXT_PATTERN.search(line)
            if not m:
                continue

            payload = m.group("payload").strip().split()
            payload = payload[:8] + ["00"] * (8 - len(payload))

            rows.append({
                "timestamp": float(m.group("timestamp")),
                "can_id": m.group("can_id").lower().zfill(4),
                "dlc": int(m.group("dlc")),
                **{f"byte_{i}": int(payload[i], 16) for i in range(8)},
                "label": label
            })
    return pd.DataFrame(rows)


def parse_csv_log(path: str, label: str = "unknown") -> pd.DataFrame:
    """Car-Hacking Dataset csv 형식을 최대한 자동 인식하여 DataFrame으로 변환한다."""
    df = pd.read_csv(path)

    rename = {}
    for c in df.columns:
        low = c.lower()
        if "timestamp" in low or low == "time":
            rename[c] = "timestamp"
        elif low in ["id", "can_id", "arbitration_id"]:
            rename[c] = "can_id"
        elif low == "dlc":
            rename[c] = "dlc"
        elif "data" in low or "payload" in low:
            rename[c] = "payload"

    df = df.rename(columns=rename)

    if "can_id" in df.columns:
        df["can_id"] = df["can_id"].astype(str).str.replace("0x", "", regex=False).str.lower().str.zfill(4)

    if "payload" in df.columns:
        payloads = df["payload"].astype(str).str.replace(" ", "")
        for i in range(8):
            df[f"byte_{i}"] = payloads.str[i*2:i*2+2].apply(lambda x: int(x, 16) if len(x) == 2 else 0)

    if "dlc" not in df.columns:
        df["dlc"] = 8
    if "label" not in df.columns:
        df["label"] = label

    required = ["timestamp", "can_id", "dlc"] + [f"byte_{i}" for i in range(8)] + ["label"]
    return df[required].dropna().reset_index(drop=True)


def load_can_file(path: str, label: str = "unknown") -> pd.DataFrame:
    """확장자에 따라 txt/csv 파서를 선택한다."""
    path_obj = Path(path)
    if path_obj.suffix.lower() == ".csv":
        return parse_csv_log(path, label)
    return parse_txt_log(path, label)
