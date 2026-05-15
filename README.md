# CAN Bus IDS Project

## 목표
교수님이 제공한 CAN 로그를 이용해 차량 CAN Bus 공격을 탐지하고, 탐지 결과를 JSON/API/WebSocket으로 대시보드에 전달한다.

## 아키텍처
정상 CAN 로그 → 파싱 → 정상 baseline 생성 → 실시간 sliding window feature extraction → Rule-based IDS → mitigation decision → JSON/API/WebSocket → dashboard

추가 확장:
정상/공격 feature dataset → ML model 학습 → 실시간 feature 입력 → ML 공격 분류/이상탐지

## 폴더 구조
```text
ids/
├── data/                  # 교수님 데이터셋 배치
├── models/                # 학습된 ML 모델 저장
├── src/
│   ├── parser.py
│   ├── feature_extractor.py
│   ├── rule_based_ids.py
│   ├── ml_ids.py
│   ├── mitigation.py
│   ├── realtime_engine.py
│   ├── api_server.py
│   ├── evaluator.py
│   ├── main_rule_demo.py
│   └── train_ml_demo.py
├── notebooks/
├── requirements.txt
└── README.md
```

## 실행 방법

### 1. 설치
```bash
cd ids
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate    # macOS/Linux

pip install -r requirements.txt
```

### 2. 데이터 넣기
`ids/data/` 폴더에 다음 파일을 넣는다.

- Attack_free_dataset.txt
- DoS_attack_dataset.txt
- Fuzzy_attack_dataset.txt
- Impersonation_attack_dataset.txt
- normal_run_data
- DoS_dataset.csv
- Fuzzy_dataset.csv
- gear_dataset.csv
- RPM_dataset.csv

### 3. Rule-based IDS 실행
`src/main_rule_demo.py`의 경로 변수를 자신의 파일명에 맞게 수정한다.

```python
NORMAL_PATH = "../data/Attack_free_dataset.txt"
ATTACK_PATH = "../data/DoS_attack_dataset.txt"
```

실행:

```bash
cd src
python main_rule_demo.py
```

### 4. API 서버 실행
`src/api_server.py`의 `NORMAL_DATA_PATH`를 수정한 뒤 실행한다.

```bash
cd src
uvicorn api_server:app --reload --host 0.0.0.0 --port 8000
```

POST 요청 예시:

```json
{
  "timestamp": 1479121434.850202,
  "can_id": "0350",
  "dlc": 8,
  "byte_0": 5,
  "byte_1": 40,
  "byte_2": 132,
  "byte_3": 102,
  "byte_4": 109,
  "byte_5": 0,
  "byte_6": 0,
  "byte_7": 162
}
```

응답 예시:

```json
{
  "timestamp": 1479121434.850202,
  "can_id": "0350",
  "status": "attack",
  "attack_type": "DoS",
  "risk_score": 0.92,
  "reason": [
    "ID frequency exceeded threshold",
    "Inter-arrival time too short"
  ],
  "mitigation_action": "rate_limit",
  "latency_ms": 1.7
}
```

## Rule-based 탐지 로직
- Unknown CAN ID 탐지
- 특정 ID 초당 등장 횟수 이상 탐지
- Inter-arrival time 이상 탐지
- CAN ID 주기성 깨짐 탐지
- Payload entropy 이상 탐지
- Payload hamming distance 급변 탐지
- Speed/RPM/Gear 값 급변 추정 탐지
- Bus load 급증 탐지

## Feature 목록
- timestamp
- can_id
- dlc
- payload bytes
- id_frequency_per_window
- inter_arrival_time
- period_deviation
- payload_entropy
- payload_hamming_distance
- payload_mean
- payload_std
- unique_id_count
- bus_load
- label

## 완화 로직
- Unknown ID: drop_unknown_id
- DoS/Flooding: rate_limit
- 위험도 높음: drop_frame 또는 ecu_isolation
- 정상: allow

## 평가 지표
- accuracy
- precision
- recall
- F1-score
- detection latency
- false positive rate

## 발표 요약 문장
본 IDS는 정상 CAN traffic으로부터 ID 목록, 주기, 빈도, payload 변화량 baseline을 생성한 뒤, 실시간 sliding window에서 추출한 feature와 비교하여 DoS, Fuzzy, Spoofing, Gear/RPM 공격을 탐지한다. 탐지 결과는 JSON과 WebSocket으로 대시보드에 전달되며, 공격 프레임은 drop, rate-limit, ECU isolation 상태 표시 등으로 완화한다.
