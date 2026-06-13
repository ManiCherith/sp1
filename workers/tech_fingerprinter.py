#!/usr/bin/env python3
"""
Worker: tech_fingerprinter
Responsibility: Analyze HTTP headers and HTML metadata to determine the technology stack.
"""

import sys
import json
import requests
import re
import urllib3
from datetime import datetime, timezone

# Disable SSL warnings for self-signed or expired certificates during recon
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def fingerprint_stack(domain):
    response_template = {
        "target_domain": domain,
        "module_name": "tech_fingerprinter",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "success",
        "data": {
            "type": "tech_stack",
            "artifacts": []
        }
    }

    # We will check the secure HTTPS endpoint first
    url = f"https://{domain}"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    }

    try:
        response = requests.get(url, headers=headers, timeout=10, verify=False, allow_redirects=True)
        
        detected_tech = []

        # 1. Analyze HTTP Headers (The Server & Framework layer)
        server_header = response.headers.get("Server", "")
        if server_header:
            detected_tech.append({"technology": server_header, "category": "Web Server"})

        x_powered_by = response.headers.get("X-Powered-By", "")
        if x_powered_by:
            detected_tech.append({"technology": x_powered_by, "category": "Backend Framework"})
            
        x_aspnet = response.headers.get("X-AspNet-Version", "")
        if x_aspnet:
            detected_tech.append({"technology": f"ASP.NET {x_aspnet}", "category": "Backend Framework"})

        # 2. Extract Security Headers (Good for the "Issues" tab later)
        if "Strict-Transport-Security" not in response.headers:
            detected_tech.append({"technology": "Missing HSTS", "category": "Security Vulnerability"})

        # 3. Analyze HTML Metadata (The Frontend layer)
        html_content = response.text
        
        # Look for the meta generator tag (e.g., WordPress, Joomla)
        generator_match = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']+)["\']', html_content, re.IGNORECASE)
        if generator_match:
            detected_tech.append({"technology": generator_match.group(1), "category": "CMS / Generator"})

        # Look for common frontend frameworks in the source code
        if "react" in html_content.lower() or "data-reactroot" in html_content:
            detected_tech.append({"technology": "React.js", "category": "Frontend Framework"})
        if "vue" in html_content.lower() or "data-v-" in html_content:
            detected_tech.append({"technology": "Vue.js", "category": "Frontend Framework"})
        if "wp-content" in html_content.lower():
            detected_tech.append({"technology": "WordPress", "category": "CMS"})

        # Deduplicate and append to artifacts
        unique_tech = {f"{item['technology']}-{item['category']}": item for item in detected_tech}.values()
        response_template["data"]["artifacts"] = list(unique_tech)

        # If nothing was found, explicitly state it
        if not response_template["data"]["artifacts"]:
             response_template["data"]["artifacts"] = [{"technology": "Custom/Obfuscated Stack", "category": "Unknown"}]

    except requests.exceptions.RequestException as e:
        response_template["status"] = "error"
        response_template["data"]["artifacts"] = [f"Failed to connect to {domain}: {str(e)}"]

    return response_template

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(1)
        
    target = sys.argv[1].strip().lower()
    output_data = fingerprint_stack(target)
    
    print(json.dumps(output_data))
