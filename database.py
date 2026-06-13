#!/usr/bin/env python3
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "recon_state.db")

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target_domain TEXT NOT NULL, scan_time TEXT NOT NULL, UNIQUE(target_domain, scan_time));
        CREATE TABLE IF NOT EXISTS subdomains (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, host TEXT NOT NULL, environment TEXT, data_source TEXT, FOREIGN KEY(scan_id) REFERENCES scans(id));
        CREATE TABLE IF NOT EXISTS infrastructure (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, record_type TEXT, value TEXT, context TEXT, open_ports TEXT, cpes TEXT, FOREIGN KEY(scan_id) REFERENCES scans(id));
        CREATE TABLE IF NOT EXISTS tech_stack (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, host TEXT, technology TEXT, category TEXT, FOREIGN KEY(scan_id) REFERENCES scans(id));
        CREATE TABLE IF NOT EXISTS certificates (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, host TEXT, issuer TEXT, subject TEXT, expires TEXT, days_remaining INTEGER, is_valid BOOLEAN, security_issues TEXT, FOREIGN KEY(scan_id) REFERENCES scans(id));
    """)
    conn.commit()
    conn.close()

def ingest_json(json_data):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    target = json_data.get("scan_target")
    scan_time = json_data.get("scan_time")
    cursor.execute("INSERT OR IGNORE INTO scans (target_domain, scan_time) VALUES (?, ?)", (target, scan_time))
    cursor.execute("SELECT id FROM scans WHERE target_domain = ? AND scan_time = ?", (target, scan_time))
    scan_id = cursor.fetchone()[0]

    for module in json_data.get("modules_executed", []):
        data = module.get("data", {})
        artifacts = data.get("artifacts", [])
        host = module.get("target_domain")
        
        if data.get("type") == "subdomain_list":
            for item in artifacts:
                if isinstance(item, dict):
                    cursor.execute("INSERT INTO subdomains (scan_id, host, environment, data_source) VALUES (?, ?, ?, ?)", (scan_id, item.get("host"), item.get("inferred_environment"), item.get("data_source")))
        elif data.get("type") == "dns_records":
            for item in artifacts:
                if isinstance(item, dict):
                    cursor.execute("INSERT INTO infrastructure (scan_id, record_type, value, context) VALUES (?, ?, ?, ?)", (scan_id, item.get("record_type"), item.get("value"), item.get("context")))
        elif data.get("type") == "tech_stack":
            for item in artifacts:
                cursor.execute("INSERT INTO tech_stack (scan_id, host, technology, category) VALUES (?, ?, ?, ?)", (scan_id, host, item.get("technology"), item.get("category")))
        elif data.get("type") == "ssl_certificate":
            for item in artifacts:
                cursor.execute("INSERT INTO certificates (scan_id, host, issuer, subject, expires, days_remaining, is_valid, security_issues) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (scan_id, item.get("host"), item.get("issuer"), item.get("subject"), item.get("expires"), item.get("days_remaining"), item.get("is_valid"), ",".join(item.get("security_issues", []))))
    
    conn.commit()
    conn.close()
    return scan_id
