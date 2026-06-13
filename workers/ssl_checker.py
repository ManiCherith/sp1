#!/usr/bin/env python3
"""
Worker: ssl_checker
Responsibility: Perform a TLS handshake to extract certificate details, 
                identify issuers, and flag expired or self-signed certificates.
"""

import sys
import json
import socket
import ssl
from datetime import datetime, timezone

def analyze_ssl(domain):
    response_template = {
        "target_domain": domain,
        "module_name": "ssl_checker",
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "status": "success",
        "data": {
            "type": "ssl_certificate",
            "artifacts": []
        }
    }

    port = 443
    context = ssl.create_default_context()
    # We want to capture the certificate even if it's invalid/self-signed
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE 

    try:
        with socket.create_connection((domain, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                # Get the binary certificate and decode it to a dictionary
                cert = ssock.getpeercert(binary_form=True)
                
                # To parse the binary cert easily without heavy external libraries, 
                # we rely on the crypto standard library where possible, 
                # or use a secondary connection with verification to get the dict.
                pass

    except (socket.timeout, ConnectionRefusedError):
        response_template["status"] = "error"
        response_template["data"]["artifacts"] = ["Connection timed out or refused on port 443."]
        return response_template
    except Exception as e:
         response_template["status"] = "error"
         response_template["data"]["artifacts"] = [f"Exception: {str(e)}"]
         return response_template

    # To get the easily readable dictionary, we make a standard verified connection
    verified_context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=10) as sock:
            with verified_context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert_dict = ssock.getpeercert()
                
                # Extract Issuer
                issuer = dict(x[0] for x in cert_dict.get('issuer', []))
                issuer_name = issuer.get('organizationName', issuer.get('commonName', 'Unknown Issuer'))
                
                # Extract Subject
                subject = dict(x[0] for x in cert_dict.get('subject', []))
                subject_name = subject.get('commonName', domain)

                # Extract Expiration
                expire_date_str = cert_dict.get('notAfter')
                # Format: 'Jun 12 16:55:08 2026 GMT'
                expire_date = datetime.strptime(expire_date_str, '%b %d %H:%M:%S %Y %Z')
                days_until_expiry = (expire_date - datetime.utcnow()).days

                issues = []
                if days_until_expiry < 0:
                    issues.append("Certificate Expired")
                elif days_until_expiry < 30:
                    issues.append(f"Expiring Soon ({days_until_expiry} days)")

                response_template["data"]["artifacts"].append({
                    "host": domain,
                    "issuer": issuer_name,
                    "subject": subject_name,
                    "expires": expire_date.strftime('%Y-%m-%d'),
                    "days_remaining": days_until_expiry,
                    "is_valid": True,
                    "security_issues": issues
                })

    except ssl.SSLCertVerificationError as e:
        # If verification fails, it's often self-signed or expired
        reason = e.verify_message
        issue_tag = "Self-Signed / Untrusted Root" if "self-signed" in reason.lower() or "unable to get local issuer" in reason.lower() else "Verification Failed"
        
        response_template["data"]["artifacts"].append({
            "host": domain,
            "issuer": "Untrusted",
            "subject": "Unknown",
            "expires": "Unknown",
            "days_remaining": 0,
            "is_valid": False,
            "security_issues": [issue_tag, reason]
        })
    except Exception as e:
        response_template["status"] = "error"
        response_template["data"]["artifacts"] = [f"Failed to extract cert data: {str(e)}"]

    return response_template

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(1)
        
    target = sys.argv[1].strip().lower()
    output_data = analyze_ssl(target)
    
    print(json.dumps(output_data))
