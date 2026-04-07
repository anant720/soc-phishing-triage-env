import json
import random
import sqlite3
import uuid
import datetime

DB_PATH = "triage_scenarios.db"

def random_hex(length=8):
    return "".join(random.choices("0123456789ABCDEF", k=length))

def generate_background_logs(host_id, count=100, start_time=None):
    if start_time is None:
        start_time = datetime.datetime.now() - datetime.timedelta(days=1)
    
    logs = []
    procs = ["svchost.exe", "explorer.exe", "chrome.exe", "SearchIndexer.exe"]
    for i in range(count):
        dt = start_time + datetime.timedelta(minutes=i)
        logs.append({
            "host_id": host_id,
            "timestamp": dt.isoformat(),
            "event_type": "ProcessCreate",
            "process": f"C:\\Windows\\System32\\{random.choice(procs)}",
            "commandline": "",
            "target_ip": "",
            "target_domain": "",
            "parent_process": "C:\\Windows\\System32\\services.exe",
            "is_malicious": 0,
            "email_id": "",
            "details": json.dumps({"action": "started"}),
        })
    return logs

def make_dns_exfil_incident(conn):
    incident_id = f"INC-{random_hex(8)}"
    host_id = f"WORKSTATION-{random.randint(100, 999)}"
    
    start_time = datetime.datetime.now() - datetime.timedelta(hours=2)
    # Background logs
    logs = generate_background_logs(host_id, 150, start_time)
    
    # Malicious logs
    malicious_domain = f"exfil-{random_hex(4)}.badactor.com"
    for i in range(20):
        dt = start_time + datetime.timedelta(minutes=50, seconds=i*5)
        encoded_data = random_hex(16)
        query = f"{encoded_data}.{malicious_domain}"
        logs.append({
            "host_id": host_id,
            "timestamp": dt.isoformat(),
            "event_type": "NetworkConnect",
            "process": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "commandline": f"Resolve-DnsName -Name {query}",
            "target_ip": "8.8.8.8",
            "target_domain": query,
            "parent_process": "C:\\Windows\\explorer.exe",
            "is_malicious": 1,
            "email_id": "",
            "details": json.dumps({"port": 53, "protocol": "udp"}),
        })
    
    # Sort logs
    logs.sort(key=lambda x: x["timestamp"])
    
    log_ids = []
    cur = conn.cursor()
    for lg in logs:
        cur.execute(
            """INSERT INTO sysmon_endpoint_logs 
            (host_id, timestamp, event_type, process, commandline, target_ip, target_domain, parent_process, is_malicious, email_id, details) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (lg["host_id"], lg["timestamp"], lg["event_type"], lg["process"], lg["commandline"], 
             lg["target_ip"], lg["target_domain"], lg["parent_process"], lg["is_malicious"], lg["email_id"], lg["details"])
        )
        log_ids.append(cur.lastrowid)
        
    cur.execute(
        """INSERT INTO incident_bundles 
        (incident_id, alert_summary, difficulty_tier, is_malicious, attack_type, primary_host, affected_hosts, log_ids, threat_context)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            incident_id,
            "High volume of DNS requests to unknown external domain",
            "Hard",
            1,
            "dns_exfil",
            host_id,
            json.dumps([host_id]),
            json.dumps(log_ids),
            "Emerging threat group utilizing DNS tunneling for data exfiltration"
        )
    )

def make_cred_dump_incident(conn):
    incident_id = f"INC-{random_hex(8)}"
    host_id = f"SERVER-{random.randint(100, 999)}"
    
    start_time = datetime.datetime.now() - datetime.timedelta(hours=2)
    # Background logs
    logs = generate_background_logs(host_id, 180, start_time)
    
    # Malicious logs
    dt = start_time + datetime.timedelta(minutes=90)
    
    # Add procdump execution
    logs.append({
        "host_id": host_id,
        "timestamp": dt.isoformat(),
        "event_type": "ProcessCreate",
        "process": "C:\\Temp\\procdump.exe",
        "commandline": "procdump.exe -ma lsass.exe C:\\Temp\\lsass.dmp",
        "target_ip": "",
        "target_domain": "",
        "parent_process": "C:\\Windows\\System32\\cmd.exe",
        "is_malicious": 1,
        "email_id": "",
        "details": json.dumps({"action": "dump_lsass"}),
    })
    
    dt2 = dt + datetime.timedelta(seconds=2)
    logs.append({
        "host_id": host_id,
        "timestamp": dt2.isoformat(),
        "event_type": "ProcessAccess",
        "process": "C:\\Temp\\procdump.exe",
        "commandline": "",
        "target_ip": "",
        "target_domain": "",
        "parent_process": "",
        "is_malicious": 1,
        "email_id": "",
        "details": json.dumps({"target_process": "lsass.exe", "access": "0x1000"}),
    })
    
    # Add threat intel for procdump hash
    procdump_hash = "da39a3ee5e6b4b0d3255bfef95601890afd80709" # Dummy
    cur = conn.cursor()
    cur.execute("INSERT OR IGNORE INTO file_hashes (hash, filename, is_malicious, family, severity) VALUES (?, ?, ?, ?, ?)",
                (procdump_hash, "procdump.exe", 1, "CredentialDumper", "High"))
    
    # Sort logs
    logs.sort(key=lambda x: x["timestamp"])
    
    log_ids = []
    for lg in logs:
        cur.execute(
            """INSERT INTO sysmon_endpoint_logs 
            (host_id, timestamp, event_type, process, commandline, target_ip, target_domain, parent_process, is_malicious, email_id, details) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (lg["host_id"], lg["timestamp"], lg["event_type"], lg["process"], lg["commandline"], 
             lg["target_ip"], lg["target_domain"], lg["parent_process"], lg["is_malicious"], lg["email_id"], lg["details"])
        )
        log_ids.append(cur.lastrowid)
        
    cur.execute(
        """INSERT INTO incident_bundles 
        (incident_id, alert_summary, difficulty_tier, is_malicious, attack_type, primary_host, affected_hosts, log_ids, threat_context)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            incident_id,
            "Suspicious process access to lsass.exe detected",
            "Hard",
            1,
            "credential_dumping",
            host_id,
            json.dumps([host_id]),
            json.dumps(log_ids),
            "Recent uptick in OS credential dumping via Sysinternals tools"
        )
    )

def main():
    conn = sqlite3.connect(DB_PATH)
    for _ in range(15):
        make_dns_exfil_incident(conn)
        make_cred_dump_incident(conn)
    conn.commit()
    conn.close()
    print("Added 15 dns_exfil and 15 credential_dumping scenarios.")

if __name__ == "__main__":
    main()
