#!/usr/bin/env python3
"""
Mode 1: Global OSINT Engine Orchestrator
Responsibility: Execute passive data workers in parallel and aggregate stdout streams.
"""
import database
import sys
import os
import json
import subprocess
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

# Define the absolute paths to our independent Unix workers
WORKER_DIRECTORY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "workers")
ACTIVE_WORKERS = [
    "cert_scraper.py",
    "dns_analyzer.py",
    "port_cache.py",
    "tech_fingerprinter.py",    
    "ssl_checker.py"
]

def execute_worker(worker_name, target_domain):
    """Executes a single standalone worker process and returns its stdout JSON parsing."""
    worker_path = os.path.join(WORKER_DIRECTORY, worker_name)
    
    if not os.path.exists(worker_path):
        return {
            "target_domain": target_domain,
            "module_name": worker_name,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "status": "error",
            "data": {"type": "error", "artifacts": [f"Worker script not found at {worker_path}"]}
        }

    try:
        # Run worker as an isolated system process passing the domain as an argument
        process = subprocess.Popen(
            [sys.executable, worker_path, target_domain],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        stdout, stderr = process.communicate(timeout=45)

        if process.returncode == 0:
            return json.loads(stdout.strip())
        else:
            return {
                "target_domain": target_domain,
                "module_name": worker_name,
               "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "status": "error",
                "data": {"type": "error", "artifacts": [f"Exit code {process.returncode}: {stderr.strip()}"]}
            }

    except subprocess.TimeoutExpired:
        process.kill()
        return {
            "target_domain": target_domain,
            "module_name": worker_name,
           "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "status": "error",
            "data": {"type": "error", "artifacts": ["Worker execution timed out after 45 seconds."]}
        }
    except Exception as e:
        return {
            "target_domain": target_domain,
            "module_name": worker_name,
           "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "status": "error",
            "data": {"type": "error", "artifacts": [str(e)]}
        }

def main():
    if len(sys.argv) != 2:
        print("[-] Usage: python3 recon.py <domain>", file=sys.stderr)
        sys.exit(1)

    target_domain = sys.argv[1].strip().lower()
    print(f"[*] Initializing Mode 1 Engine for target: {target_domain}", file=sys.stderr)

    aggregated_results = {
        "scan_target": target_domain,
        "scan_time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "modules_executed": []
    }

    # Execute workers concurrently using a thread pool
    with ThreadPoolExecutor(max_workers=len(ACTIVE_WORKERS)) as executor:
        future_to_worker = {
            executor.submit(execute_worker, worker, target_domain): worker 
            for worker in ACTIVE_WORKERS
        }
        
        for future in as_completed(future_to_worker):
            worker_name = future_to_worker[future]
            try:
                module_data = future.result()
                aggregated_results["modules_executed"].append(module_data)
                print(f"[+] Module completed: {worker_name}", file=sys.stderr)
            except Exception as e:
                print(f"[-] Critical exception tracking {worker_name}: {e}", file=sys.stderr)

   # Initialize DB (creates file/tables if they don't exist)
    database.init_db()
    
    # Save the data
    scan_id = database.ingest_json(aggregated_results)
    
    if scan_id:
        print(f"[+] Data successfully persisted to local SQLite database (Scan ID: {scan_id})", file=sys.stderr)

    # Output pure JSON to stdout so it can still be piped if needed
    print(json.dumps(aggregated_results, indent=2))

if __name__ == "__main__":
    main()

