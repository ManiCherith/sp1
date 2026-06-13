#!/usr/bin/env python3
"""
Worker: cert_scraper (Production Hardened)
Responsibility: Query live Certificate Transparency logs via crt.sh.
                Failover automatically to HackerTarget Passive Cache if crt.sh experiences a 502/Timeout.
"""

import sys
import json
import requests
from datetime import datetime, timezone

def fallback_hackertarget(domain, response_template):
    """Fallback passive query to preserve scan success if primary infrastructure is down."""
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        response = requests.get(url, timeout=15)
        if response.status_code == 200 and "error" not in response.text.lower():
            lines = response.text.strip().split("\n")
            unique_hosts = set()
            
            for line in lines:
                parts = line.split(",")
                if parts:
                    host = parts[0].strip().lower()
                    if host.endswith(domain):
                        unique_hosts.add(host)

            for host in sorted(unique_hosts):
                environment = "production"
                if any(kw in host for kw in ["dev", "test", "stage", "staging", "internal", "qa", "admin"]):
                    environment = "development"

                response_template["data"]["artifacts"].append({
                    "host": host,
                    "data_source": "HackerTarget Passive Cache (Failover)",
                    "inferred_environment": environment
                })
            
            response_template["status"] = "success"
            # Add note indicating failover occurred
            response_template["data"]["source_note"] = "Primary crt.sh failed; successfully failed over to HackerTarget."
            return response_template
    except Exception as e:
        response_template["status"] = "error"
        response_template["data"]["artifacts"] = [f"Primary crt.sh failed (502). Fallback failed: {str(e)}"]
        return response_template

def scrape_crt_sh(domain):
    response_template = {
        "target_domain": domain,
        "module_name": "cert_scraper",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "success",
        "data": {
            "type": "subdomain_list",
            "artifacts": []
        }
    }

    url = f"https://crt.sh/?q=%.{domain}&output=json"
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) PassiveReconEngine/1.0"
    }

    try:
        response = requests.get(url, headers=headers, timeout=20)
        
        # If crt.sh returns a server failure (like 502), trigger failover instantly
        if response.status_code in [502, 503, 504, 500]:
            return fallback_hackertarget(domain, response_template)

        if response.status_code != 200:
            response_template["status"] = "error"
            response_template["data"]["artifacts"] = [f"HTTP error server returned status: {response.status_code}"]
            return response_template

        raw_json = response.json()
        unique_hosts = set()

        for record in raw_json:
            name_value = record.get("name_value", "")
            for matching_name in name_value.split("\n"):
                clean_name = matching_name.strip().lower()
                if "*" not in clean_name and clean_name.endswith(domain):
                    unique_hosts.add(clean_name)

        for host in sorted(unique_hosts):
            environment = "production"
            if any(kw in host for kw in ["dev", "test", "stage", "staging", "internal", "qa", "admin"]):
                environment = "development"

            response_template["data"]["artifacts"].append({
                "host": host,
                "data_source": "Certificate Transparency Logs",
                "inferred_environment": environment
            })

    except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
        # Trigger failover on timeout network blocks
        return fallback_hackertarget(domain, response_template)
    except Exception as e:
        response_template["status"] = "error"
        response_template["data"]["artifacts"] = [f"Exception occurred: {str(e)}"]

    return response_template

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(1)
        
    target = sys.argv[1].strip().lower()
    output_data = scrape_crt_sh(target)
    
    print(json.dumps(output_data))
