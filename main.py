from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import subprocess
import hashlib
import sqlite3
from datetime import datetime
import platform

app = FastAPI(title="WinTrust Auditor SIEM", version="4.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

def init_db():
    conn = sqlite3.connect("audit_history.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans_segmented (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            hostname TEXT,
            firewall TEXT,
            defender TEXT,
            rdp_status TEXT,
            ports_internal TEXT,
            ports_external TEXT,
            integrity_hash TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

def run_windows_probe(command: str) -> str:
    try:
        result = subprocess.run(["powershell", "-Command", command], capture_output=True, text=True)
        return result.stdout.strip() if result.stdout else ""
    except Exception as e:
        return ""

def get_segmented_ports():
    cmd = 'Get-NetTCPConnection -State Listen | ForEach-Object { "$($_.LocalAddress)|$($_.LocalPort)" } | Sort-Object -Unique'
    output = run_windows_probe(cmd)
    
    internal = set()
    external = set()
    
    for line in output.splitlines():
        if "|" in line:
            ip, port = line.split("|")
            try:
                port_num = int(port)
                if ip in ("127.0.0.1", "::1"):
                    internal.add(port_num)
                else:
                    external.add(port_num)
            except ValueError:
                continue
                
    int_str = ", ".join(map(str, sorted(internal))) if internal else "None"
    ext_str = ", ".join(map(str, sorted(external))) if external else "None"
    
    return int_str, ext_str

@app.get("/api/v1/audit/run")
def run_and_save_audit():
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    host = platform.node()

    firewall = run_windows_probe("Get-NetFirewallProfile | Where-Object {$_.Enabled -eq $true} | Select-Object -ExpandProperty Name")
    defender = run_windows_probe("Get-MpComputerStatus | Select-Object -ExpandProperty RealTimeProtectionEnabled")
    rdp_status = run_windows_probe("netstat -an | findstr 3389 | findstr LISTENING")
    
    ports_internal, ports_external = get_segmented_ports()

    firewall_status = firewall if firewall else "Disabled"
    defender_status = "Active" if defender == "True" else "Disabled/Managed by Third Party"
    rdp_out = "Secure (Closed)" if not rdp_status else "VULNERABLE (Port 3389 Open)"

    raw_payload = f"{host}|{timestamp}|{firewall_status}|{defender_status}|{rdp_out}|{ports_internal}|{ports_external}"
    audit_hash = hashlib.sha256(raw_payload.encode('utf-8')).hexdigest()

    conn = sqlite3.connect("audit_history.db")
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO scans_segmented (timestamp, hostname, firewall, defender, rdp_status, ports_internal, ports_external, integrity_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (timestamp, host, firewall_status, defender_status, rdp_out, ports_internal, ports_external, audit_hash)
    )
    conn.commit()
    conn.close()

    return {"message": "Audit successfully recorded", "hash": audit_hash}

@app.get("/api/v1/audit/history")
def get_audit_history():
    conn = sqlite3.connect("audit_history.db")
    cursor = conn.cursor()
    cursor.execute("SELECT timestamp, firewall, defender, rdp_status, ports_internal, ports_external, integrity_hash FROM scans_segmented ORDER BY id DESC LIMIT 15")
    rows = cursor.fetchall()
    conn.close()
    
    history = []
    for row in rows:
        history.append({
            "timestamp": row[0],
            "firewall": row[1],
            "defender": row[2],
            "rdp_status": row[3],
            "ports_internal": row[4],
            "ports_external": row[5],
            "hash": row[6]
        })
    return {"history": history}