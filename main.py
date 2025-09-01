import asyncio
import json
import datetime
import win32evtlog
from fastapi import FastAPI, WebSocket, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

# Initialize FastAPI
app = FastAPI()
templates = Jinja2Templates(directory="templates")

# Store logs in memory for prototype
logs_data = []
clients = []

# Custom rule for triggering alerts
def check_custom_conditions(event_record):
    suspicious_event_ids = {4625, 4720, 4726}
    suspicious_keywords = ["unauthorized", "malware", "failed attempt"]

    if event_record['EventID'] in suspicious_event_ids:
        return {"alert": True, "reason": f"Suspicious EventID {event_record['EventID']}"}

    if any(keyword in event_record['Message'].lower() for keyword in suspicious_keywords):
        return {"alert": True, "reason": "Suspicious message content"}

    return {"alert": False}


# Function to fetch logs from Windows Event Viewer
def fetch_windows_logs(log_type="Security", max_events=5):
    server = 'localhost'
    hand = win32evtlog.OpenEventLog(server, log_type)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    events = win32evtlog.ReadEventLog(hand, flags, 0)

    results = []
    if events:
        for event in events[:max_events]:
            log_entry = {
                "TimeGenerated": event.TimeGenerated.strftime("%Y-%m-%d %H:%M:%S"),
                "SourceName": event.SourceName,
                "EventID": event.EventID,
                "EventType": event.EventType,
                "Category": event.EventCategory,
                "Message": str(event.StringInserts)
            }
            results.append(log_entry)
    return results

# Background task to monitor logs
async def log_monitor():
    while True:
        new_logs = fetch_windows_logs(max_events=3)
        for log in new_logs:
            if log not in logs_data:
                logs_data.append(log)
                alert_flag = check_custom_conditions(log)
                payload = {
                    "new_log": log,
                    "alert": alert_flag,
                    "total_logs": len(logs_data)
                }
                for client in clients:
                    await client.send_text(json.dumps(payload))
        await asyncio.sleep(5)

@app.on_event("startup")
async def startup_event():
    asyncio.create_task(log_monitor())

# Serve dashboard UI
@app.get("/", response_class=HTMLResponse)
async def get_dashboard(request: Request):
    return templates.TemplateResponse("dashboard.html", {"request": request})

# WebSocket for live updates
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    clients.append(websocket)
    try:
        while True:
            await websocket.receive_text()  # Keep connection alive
    except:
        clients.remove(websocket)
