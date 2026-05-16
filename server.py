import os
import sqlite3
from fastapi import FastAPI
from pydantic import BaseModel
from datetime import datetime
import uvicorn

# --- Bulletproof Database Path ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "sentinel_telemetry.db")

app = FastAPI(title="Sentinel-X Command Server")

# --- 1. Database Initialization ---
def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS telemetry (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, event_type TEXT, 
            pid INTEGER, process_name TEXT, file_path TEXT, file_size INTEGER, sha256_hash TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, pid INTEGER, 
            file_path TEXT, sha256_hash TEXT, status TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS commands (
            id INTEGER PRIMARY KEY AUTOINCREMENT, pid INTEGER, action TEXT, status TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threat_intel (
            sha256_hash TEXT PRIMARY KEY, description TEXT
        )
    """)
    
    # Seed the dummy malware hash for testing
    try:
        cursor.execute(
            "INSERT OR IGNORE INTO threat_intel (sha256_hash, description) VALUES (?, ?)",
            ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "Mock.Ransomware.SentinelX")
        )
    except sqlite3.Error:
        pass

    conn.commit()
    conn.close()

init_db()

# --- 2. Schemas ---
class TelemetryPayload(BaseModel):
    event_type: str
    pid: int = None
    process_name: str = None
    file_path: str = None
    file_size: int = None
    sha256_hash: str = None

class CommandPayload(BaseModel):
    pid: int
    action: str

# --- 3. API Endpoints ---
@app.post("/api/telemetry")
def receive_telemetry(payload: TelemetryPayload):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Log to telemetry
    cursor.execute("""
        INSERT INTO telemetry (timestamp, event_type, pid, process_name, file_path, file_size, sha256_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (timestamp, payload.event_type, payload.pid, payload.process_name, payload.file_path, payload.file_size, payload.sha256_hash))
    
    # Check for malware
    if payload.sha256_hash:
        cursor.execute("SELECT description FROM threat_intel WHERE sha256_hash = ?", (payload.sha256_hash,))
        threat = cursor.fetchone()
        
        if threat:
            cursor.execute("""
                INSERT INTO alerts (timestamp, pid, file_path, sha256_hash, status)
                VALUES (?, ?, ?, ?, 'UNRESOLVED')
            """, (timestamp, payload.pid, payload.file_path, payload.sha256_hash))
            
            if payload.pid:
                cursor.execute("""
                    INSERT INTO commands (pid, action, status) VALUES (?, 'KILL_PROCESS', 'PENDING')
                """, (payload.pid,))
                
            conn.commit()
            conn.close()
            return {"status": "ALERT", "msg": f"Threat detected: {threat[0]}"}
            
    conn.commit()
    conn.close()
    return {"status": "SUCCESS", "msg": "Telemetry logged."}

@app.get("/api/commands")
def fetch_pending_commands():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT id, pid, action FROM commands WHERE status = 'PENDING' ORDER BY id ASC LIMIT 1")
    command = cursor.fetchone()
    
    if command:
        cmd_id, pid, action = command
        cursor.execute("UPDATE commands SET status = 'SENT' WHERE id = ?", (cmd_id,))
        conn.commit()
        conn.close()
        return {"has_command": True, "pid": pid, "action": action}
        
    conn.close()
    return {"has_command": False}

@app.post("/api/dashboard/kill")
def manual_kill_override(payload: CommandPayload):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO commands (pid, action, status) VALUES (?, ?, 'PENDING')
    """, (payload.pid, payload.action))
    conn.commit()
    conn.close()
    return {"status": "QUEUED"}

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)