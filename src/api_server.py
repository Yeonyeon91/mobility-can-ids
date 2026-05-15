import asyncio
from fastapi import FastAPI, WebSocket
from pydantic import BaseModel
from typing import Optional, List
from realtime_engine import build_engine_from_normal
from parser import load_can_file

NORMAL_DATA_PATH = "../data/Attack_free_dataset.txt"  # 사용자가 직접 수정
WINDOW_SEC = 1.0

app = FastAPI(title="CAN Bus IDS API")

engine = None
baseline = None

class CANFrame(BaseModel):
    timestamp: float
    can_id: str
    dlc: int = 8
    byte_0: int = 0
    byte_1: int = 0
    byte_2: int = 0
    byte_3: int = 0
    byte_4: int = 0
    byte_5: int = 0
    byte_6: int = 0
    byte_7: int = 0
    label: Optional[str] = "unknown"

@app.on_event("startup")
def startup():
    global engine, baseline
    try:
        engine, baseline = build_engine_from_normal(NORMAL_DATA_PATH, window_sec=WINDOW_SEC)
        print("[OK] Baseline loaded")
    except Exception as e:
        print("[WARN] Baseline load failed. Check NORMAL_DATA_PATH:", e)

@app.get("/")
def root():
    return {"message": "CAN IDS API is running"}

@app.post("/detect")
def detect(frame: CANFrame):
    if engine is None:
        return {"error": "Engine not initialized. Check normal dataset path."}
    return engine.process_frame(frame.dict())

@app.websocket("/ws/detect")
async def websocket_detect(websocket: WebSocket):
    """대시보드가 CAN frame JSON을 보내면 탐지 결과 JSON을 즉시 반환한다."""
    await websocket.accept()
    while True:
        data = await websocket.receive_json()
        result = engine.process_frame(data)
        await websocket.send_json(result)

@app.websocket("/ws/replay")
async def websocket_replay(websocket: WebSocket):
    """테스트용: 서버가 샘플 공격 파일을 읽어 대시보드로 탐지 결과를 계속 전송."""
    await websocket.accept()
    attack_path = "../data/DoS_attack_dataset.txt"  # 사용자가 직접 수정
    df = load_can_file(attack_path, label="DoS")
    for _, row in df.iterrows():
        result = engine.process_frame(row.to_dict())
        await websocket.send_json(result)
        await asyncio.sleep(0.001)
