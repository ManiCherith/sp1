#!/usr/bin/env python3
"""
Worker: active_scanner
Responsibility: Aggressive probing of discovered subdomains for directory leakage.
"""

import sys
import json
import requests
from datetime import datetime, timezone

def run_dir_brute(domain):
    response_template = {
        "target_domain": domain,
        "module_name": "active_scanner",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "success",
        "data": {"type": "active_findings", "artifacts": []}
    }

    # Common sensitive directories to check (A tiny fraction of a real wordlist)
    sensitive_paths = ["/.git/config", "/admin", "/config", "/backup", "/.env"]
    
    for path in sensitive_paths:
        try:
            url = f"https://{domain}{path}"
            r = requests.get(url, timeout=3, verify=False)
            if r.status_code == 200:
                response_template["data"]["artifacts"].append({
                    "path": path,
                    "status": r.status_code,
                    "risk": "High"
                })
        except:
            continue
            
    return response_template

if __name__ == "__main__":
    target = sys.argv[1].strip().lower()
    print(json.dumps(run_dir_brute(target)))
