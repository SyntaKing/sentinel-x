import os
import time
import hashlib
import psutil
import requests
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Configuration
WATCH_DIRECTORY = "./watch_folder"
SERVER_URL = "http://127.0.0.1:8000"

# Ensure target directory exists safely
if not os.path.exists(WATCH_DIRECTORY):
    try:
        os.makedirs(WATCH_DIRECTORY)
        print(f"[+] Created missing local directory: {WATCH_DIRECTORY}")
    except Exception as e:
        print(f"[-] Error creating directory {WATCH_DIRECTORY}: {e}")

# ---------------------------------------------------------
# 1. Forensic Hashing Engine
# ---------------------------------------------------------
def calculate_sha256(file_path):
    """Calculates the SHA-256 hash of a file dynamically in binary chunks."""
    sha256_hash = hashlib.sha256()
    try:
        if not os.path.isfile(file_path):
            return None
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except (PermissionError, FileNotFoundError):
        # File might be locked by the system or deleted mid-read
        return None

# ---------------------------------------------------------
# 2. Network Telemetry & Remediation Engine
# ---------------------------------------------------------
def send_telemetry(payload):
    """Packages and streams JSON telemetry out to the central server."""
    try:
        response = requests.post(f"{SERVER_URL}/api/telemetry", json=payload, timeout=2)
        if response.status_code == 200:
            server_msg = response.json()
            if server_msg.get("status") == "ALERT":
                print(f"\n[!] SERVER ALERT RESPONDED: {server_msg.get('msg')}")
    except requests.exceptions.RequestException:
        # Fails silently if server is offline so the agent stays alive
        pass

def poll_for_commands():
    """Polls the command server for queued analyst mitigation actions."""
    try:
        response = requests.get(f"{SERVER_URL}/api/commands", timeout=2)
        if response.status_code == 200:
            data = response.json()
            if data.get("has_command"):
                action = data.get("action")
                target_pid = data.get("pid")
                
                print(f"\n[!!!] INCOMING REMEDIATION: {action} requested for PID {target_pid}")
                
                if action == "KILL_PROCESS":
                    try:
                        proc = psutil.Process(target_pid)
                        proc_name = proc.name()
                        proc.terminate()
                        print(f"  [+] SUCCESS: Forcefully terminated malicious process '{proc_name}' (PID: {target_pid})")
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        print(f"  [-] FAILED: Process {target_pid} already exited or access denied.")
    except requests.exceptions.RequestException:
        pass

# ---------------------------------------------------------
# 3. Telemetry Event Observers
# ---------------------------------------------------------
class TargetFolderHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory: 
            return
        
        # Give the file-write a fraction of a second to complete on disk
        time.sleep(0.2) 
        file_path = os.path.abspath(event.src_path)
        
        try:
            if os.path.exists(file_path):
                file_size = os.path.getsize(file_path)
                file_hash = calculate_sha256(file_path)
                
                if file_hash:
                    print(f"\n\n[FILE DETECTED] File dropped in watched directory!")
                    print(f" └─ Path: {file_path}")
                    print(f" └─ Size: {file_size} Bytes")
                    print(f" └─ SHA-256: {file_hash}")
                    
                    payload = {
                        "event_type": "FILE",
                        "file_path": file_path,
                        "file_size": file_size,
                        "sha256_hash": file_hash
                    }
                    send_telemetry(payload)
        except Exception as e:
            print(f"\n[-] Error auditing file modifications: {e}")

def scan_new_processes(tracked_pids):
    """Scans system processes and reports discrepancies from initial baseline."""
    try:
        current_pids = set(psutil.pids())
    except Exception:
        return
        
    new_pids = current_pids - tracked_pids
    
    for pid in new_pids:
        try:
            proc = psutil.Process(pid)
            proc_name = proc.name()
            try:
                exe_path = proc.exe()
            except (psutil.AccessDenied,  psutil.NoSuchProcess):
                exe_path = "Access Denied / System Process"
                
            print(f"\n\n[PROCESS EXECUTION] New process instance detected!")
            print(f" └─ PID: {pid}")
            print(f" └─ Name: {proc_name}")
            print(f" └─ Path: {exe_path}")
            
            payload = {
                "event_type": "PROCESS",
                "pid": pid,
                "process_name": proc_name,
                "file_path": exe_path
            }
            send_telemetry(payload)
            tracked_pids.add(pid)
            
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

# ---------------------------------------------------------
# 4. Main Entry Point
# ---------------------------------------------------------
def main():
    print("==================================================")
    print("      SENTINEL-X: REFINED USER-SPACE AGENT        ")
    print("==================================================")
    
    print("[*] Preparing for process ingestion...")
    try:
        tracked_pids = set() # We start with an empty set so EVERYTHING is flagged
        print(f"[+] Agent will now log every active PID on the system.")
    except Exception as e:
        print(f"[-] Critical failure during baselining: {e}")
        return
    
    event_handler = TargetFolderHandler()
    observer = Observer()
    observer.schedule(event_handler, path=WATCH_DIRECTORY, recursive=False)
    
    try:
        observer.start()
        print(f"[+] Directory file observer active on: {os.path.abspath(WATCH_DIRECTORY)}")
        print("[*] Monitoring armed. Scanning system for anomalies...")
        print("[*] Live Status: ", end="", flush=True)
        
        while True:
            # Active Heartbeat Indicator
            print("💚", end="", flush=True)
            
            scan_new_processes(tracked_pids)
            poll_for_commands()
            time.sleep(1.5)
            
    except KeyboardInterrupt:
        print("\n\n[-] Disarming Sentinel-X Agent. Exiting safely...")
        observer.stop()
    except Exception as e:
        print(f"\n[-] Fatal Runtime Exception: {e}")
        observer.stop()
        
    observer.join()

if __name__ == "__main__":
    main()