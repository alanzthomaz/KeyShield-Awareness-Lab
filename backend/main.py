import asyncio
import json
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse
from .keylogger import KeyLogger
from .database import init_db, get_recent_detections
import os

app = FastAPI(title="KeyShield Awareness Lab")

init_db()

# Keep track of active websocket connections
active_connections = []

async def broadcast_message(message: dict):
    for connection in active_connections:
        try:
            await connection.send_text(json.dumps(message))
        except:
            pass # Handle disconnected clients

main_loop = None

@app.on_event("startup")
async def startup_event():
    global main_loop
    main_loop = asyncio.get_running_loop()

def on_keystroke(key_data):
    if main_loop and main_loop.is_running():
        asyncio.run_coroutine_threadsafe(broadcast_message({"type": "KEYSTROKE", "data": key_data}), main_loop)

def on_detection(detection_data):
    if main_loop and main_loop.is_running():
        asyncio.run_coroutine_threadsafe(broadcast_message({"type": "DETECTION", "data": detection_data}), main_loop)

keylogger = KeyLogger(on_keystroke_cb=on_keystroke, on_detection_cb=on_detection)

@app.post("/api/start")
async def start_logging():
    keylogger.start()
    return {"status": "started"}

@app.post("/api/stop")
async def stop_logging():
    keylogger.stop()
    return {"status": "stopped"}

@app.get("/api/status")
async def get_status():
    return {"running": keylogger.is_running}

@app.get("/api/detections")
async def fetch_detections():
    return {"detections": get_recent_detections()}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    active_connections.append(websocket)
    try:
        while True:
            # Just keep the connection alive
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_connections.remove(websocket)

# Mount frontend directory for static files
frontend_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend")
app.mount("/", StaticFiles(directory=frontend_dir, html=True), name="frontend")
