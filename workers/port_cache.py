#!/usr/bin/env python3
"""
Worker: port_cache
Responsibility: Passively map open ports, hostnames, and vulnerabilities (CVEs) 
                using Shodan's free, unauthenticated InternetDB API.
"""

import sys
import json
import socket
import requests
from datetime import datetime, timezone

def get_ip_from_domain(domain):
    """Resolve a domain to its primary IPv4 address to query the cache."""
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None

def query_internetdb(ip, domain):
    response_template = {
        "target_domain": domain,
        "module_name": "port_cache",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "success",
        "data": {
            "type": "cached_exposure",
            "artifacts": []
        }
    }

    url = f"https://internetdb.shodan.io/{ip}"
    
    try:
        response = requests.get(url, timeout=15)
        
        if response.status_code == 404:
            response_template["data"]["artifacts"] = [f"No cached data found in Shodan for IP: {ip}"]
            return response_template
            
        if response.status_code != 200:
            response_template["status"] = "error"
            response_template["data"]["artifacts"] = [f"InternetDB API error: {response.status_code}"]
            return response_template

        data = response.json()
        
        # Structure the intelligence
        exposure_record = {
            "resolved_ip": ip,
            "open_ports": data.get("ports", []),
            "cpes": data.get("cpes", []), # Common Platform Enumeration (Software versions)
            "hostnames": data.get("hostnames", []),
            "tags": data.get("tags", []), # e.g., 'cloud', 'vpn', 'compromised'
            "vulnerabilities_cve": data.get("vulns", [])
        }
        
        response_template["data"]["artifacts"].append(exposure_record)

    except requests.exceptions.Timeout:
        response_template["status"] = "error"
        response_template["data"]["artifacts"] = ["Connection to InternetDB timed out."]
    except Exception as e:
        response_template["status"] = "error"
        response_template["data"]["artifacts"] = [f"Exception occurred: {str(e)}"]

    return response_template

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(1)
        
    target = sys.argv[1].strip().lower()
    
    # First, get the IP address of the target domain
    target_ip = get_ip_from_domain(target)
    
    if target_ip:
        output_data = query_internetdb(target_ip, target)
    else:
        output_data = {
            "target_domain": target,
            "module_name": "port_cache",
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "status": "error",
            "data": {"type": "error", "artifacts": ["Failed to resolve domain to IP address."]}
        }
    
    print(json.dumps(output_data))
