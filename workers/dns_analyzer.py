#!/usr/bin/env python3
"""
Worker: dns_analyzer
Responsibility: Resolve core DNS records (A, MX, TXT) and extract SaaS verification tokens.
"""

import sys
import json
import dns.resolver
from datetime import datetime, timezone

def analyze_dns(domain):
    response_template = {
        "target_domain": domain,
        "module_name": "dns_analyzer",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "success",
        "data": {
            "type": "dns_records",
            "artifacts": []
        }
    }

    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    # Core records to hunt for
    record_types = ['A', 'MX', 'TXT']

    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            for rdata in answers:
                record_value = rdata.to_text().strip('"')
                
                # Contextual tag: Default to standard record
                tag = "Standard Resolution"
                
                # Contextual tag: Identify SaaS and Cloud integrations in TXT records
                if rtype == 'TXT':
                    if "spf" in record_value:
                        tag = "Mail Security (SPF)"
                    elif "verification" in record_value or "site-verification" in record_value:
                        tag = "Third-Party SaaS Verification"

                response_template["data"]["artifacts"].append({
                    "record_type": rtype,
                    "value": record_value,
                    "context": tag
                })
        except dns.resolver.NoAnswer:
            pass # No records of this type found
        except dns.resolver.NXDOMAIN:
            response_template["status"] = "error"
            response_template["data"]["artifacts"] = ["Domain does not exist (NXDOMAIN)."]
            return response_template
        except Exception as e:
            # Catch timeouts or network issues but continue trying other record types
            response_template["data"]["artifacts"].append({
                "record_type": rtype,
                "value": f"Error: {str(e)}",
                "context": "Resolution Failure"
            })

    return response_template

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(1)
        
    target = sys.argv[1].strip().lower()
    output_data = analyze_dns(target)
    
    print(json.dumps(output_data))
