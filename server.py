#!/usr/bin/env python3
"""
Presentation Layer: Spectre ASM Web Dashboard
Responsibility: Query SQLite, aggregate security issues, and render the 6-tab interface.
"""

from flask import Flask, render_template_string, request
import sqlite3
import os

app = Flask(__name__)
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "recon_state.db")

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# --- HTML TEMPLATE WITH ALPINE.JS FOR TABS ---
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Spectre</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script defer src="https://cdn.jsdelivr.net/npm/alpinejs@3.x.x/dist/cdn.min.js"></script>
</head>
<body class="bg-[#0f172a] text-slate-300 font-sans p-4 lg:p-8 min-h-screen">

    <div class="max-w-7xl mx-auto">
        <header class="mb-8 flex flex-col md:flex-row justify-between items-start md:items-center border-b border-slate-700 pb-6">
            <div>
                <h1 class="text-4xl font-bold text-sky-400 tracking-tight flex items-center gap-3">
                    <svg class="w-8 h-8 text-sky-500" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"></path><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"></path></svg>
                    Spectre
                    A Ch.... production
                </h1>
                <p class="text-slate-400 mt-2 text-sm">Unified Passive Reconnaissance Platform</p>
            </div>
            
            <form method="GET" action="/" class="flex space-x-4 mt-4 md:mt-0">
                <select name="scan_id" class="bg-slate-800 border border-slate-600 text-white rounded p-2 text-sm focus:ring-sky-500" onchange="this.form.submit()">
                    <option value="">-- Select Target Scan --</option>
                    {% for scan in scans %}
                        <option value="{{ scan['id'] }}" {% if selected_scan_id == scan['id']|string %}selected{% endif %}>
                            {{ scan['target_domain'] }} ({{ scan['scan_time'][:16] }})
                        </option>
                    {% endfor %}
                </select>
                {% if selected_scan %}
                    <button type="button" class="bg-rose-600 hover:bg-rose-700 text-white px-4 py-2 rounded text-sm font-semibold transition opacity-50 cursor-not-allowed" title="Future Feature">
                        Launch Active Scan
                    </button>
                {% endif %}
            </form>
        </header>

        {% if selected_scan %}
            <div x-data="{ activeTab: 'overview' }">
                
                <nav class="flex overflow-x-auto border-b border-slate-700 mb-6 pb-px">
                    <template x-for="tab in ['overview', 'subdomains', 'tech_stack', 'ssl', 'dns', 'issues']">
                        <button 
                            @click="activeTab = tab"
                            :class="{'border-sky-400 text-sky-400': activeTab === tab, 'border-transparent text-slate-400 hover:text-slate-200 hover:border-slate-300': activeTab !== tab}"
                            class="whitespace-nowrap py-3 px-6 border-b-2 font-medium text-sm transition capitalize"
                            x-text="tab.replace('_', ' ')">
                        </button>
                    </template>
                </nav>

                <div x-show="activeTab === 'overview'" class="space-y-6">
                    <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
                        <div class="bg-slate-800 p-6 rounded border border-slate-700">
                            <div class="text-slate-400 text-xs uppercase tracking-wider mb-1">Target</div>
                            <div class="text-2xl font-bold text-white">{{ selected_scan['target_domain'] }}</div>
                        </div>
                        <div class="bg-slate-800 p-6 rounded border border-slate-700">
                            <div class="text-slate-400 text-xs uppercase tracking-wider mb-1">Assets Found</div>
                            <div class="text-2xl font-bold text-sky-400">{{ subdomains|length }}</div>
                        </div>
                        <div class="bg-slate-800 p-6 rounded border border-slate-700">
                            <div class="text-slate-400 text-xs uppercase tracking-wider mb-1">Primary IP</div>
                            <div class="text-2xl font-bold text-emerald-400">
                                {% for r in infra %}{% if r['record_type'] == 'A' %}{{ r['value'] }}{% endif %}{% endfor %}
                            </div>
                        </div>
                        <div class="bg-rose-900/20 p-6 rounded border border-rose-800/50">
                            <div class="text-rose-400 text-xs uppercase tracking-wider mb-1">Critical Issues</div>
                            <div class="text-2xl font-bold text-rose-500">{{ issues|length }}</div>
                        </div>
                    </div>
                </div>

                <div x-show="activeTab === 'subdomains'" style="display: none;">
                    <div class="bg-slate-800 rounded border border-slate-700 overflow-hidden">
                        <table class="min-w-full divide-y divide-slate-700">
                            <thead class="bg-slate-900/50">
                                <tr>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-slate-400 uppercase">Hostname</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-slate-400 uppercase">Environment</th>
                                    <th class="px-6 py-3 text-left text-xs font-medium text-slate-400 uppercase">Source</th>
                                </tr>
                            </thead>
                            <tbody class="divide-y divide-slate-700">
                                {% for sub in subdomains %}
                                <tr>
                                    <td class="px-6 py-4 whitespace-nowrap text-sm font-medium text-slate-200">
                                        {{ sub['host'] }}
                                        {% if sub['environment'] == 'development' %}
                                            <span class="ml-2 inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-rose-500/10 text-rose-400 border border-rose-500/20">
                                                <svg class="mr-1 h-3 w-3" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" clip-rule="evenodd"></path></svg>
                                                Target
                                            </span>
                                        {% endif %}
                                    </td>
                                    <td class="px-6 py-4 whitespace-nowrap text-sm text-slate-400 capitalize">{{ sub['environment'] }}</td>
                                    <td class="px-6 py-4 whitespace-nowrap text-sm text-slate-500 text-xs">{{ sub['data_source'] }}</td>
                                </tr>
                                {% endfor %}
                            </tbody>
                        </table>
                    </div>
                </div>

                <div x-show="activeTab === 'tech_stack'" style="display: none;" class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                    {% if not tech_stack %}
                        <div class="col-span-full p-8 text-center text-slate-500 border border-dashed border-slate-700 rounded">No technology footprints passively detected.</div>
                    {% endif %}
                    {% for tech in tech_stack %}
                    <div class="bg-slate-800 p-4 rounded border border-slate-700 flex items-center space-x-4">
                        <div class="flex-shrink-0 bg-slate-700 p-2 rounded">
                            <svg class="h-6 w-6 text-sky-400" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4"></path></svg>
                        </div>
                        <div>
                            <p class="text-sm font-medium text-white">{{ tech['technology'] }}</p>
                            <p class="text-xs text-slate-400">{{ tech['category'] }}</p>
                        </div>
                    </div>
                    {% endfor %}
                </div>

                <div x-show="activeTab === 'ssl'" style="display: none;">
                    <div class="bg-slate-800 rounded border border-slate-700 overflow-hidden p-6">
                        {% if not certs %}
                            <div class="text-center text-slate-500">No SSL data gathered.</div>
                        {% endif %}
                        {% for cert in certs %}
                            <div class="mb-4 pb-4 border-b border-slate-700 last:border-0 last:mb-0 last:pb-0">
                                <div class="flex justify-between items-start mb-2">
                                    <h3 class="text-lg font-bold text-white">{{ cert['host'] }}</h3>
                                    {% if cert['is_valid'] %}
                                        <span class="px-2 py-1 bg-emerald-500/10 text-emerald-400 text-xs rounded border border-emerald-500/20">Valid Cert</span>
                                    {% else %}
                                        <span class="px-2 py-1 bg-rose-500/10 text-rose-400 text-xs rounded border border-rose-500/20">Invalid / Untrusted</span>
                                    {% endif %}
                                </div>
                                <div class="grid grid-cols-2 gap-4 text-sm mt-4">
                                    <div><span class="text-slate-500">Issuer:</span> <span class="text-slate-200">{{ cert['issuer'] }}</span></div>
                                    <div><span class="text-slate-500">Subject:</span> <span class="text-slate-200">{{ cert['subject'] }}</span></div>
                                    <div><span class="text-slate-500">Expires:</span> <span class="text-slate-200">{{ cert['expires'] }} ({{ cert['days_remaining'] }} days)</span></div>
                                </div>
                            </div>
                        {% endfor %}
                    </div>
                </div>

                <div x-show="activeTab === 'dns'" style="display: none;" class="grid grid-cols-1 lg:grid-cols-2 gap-6">
                    <div class="bg-slate-800 rounded border border-slate-700 p-6">
                        <h3 class="text-lg font-semibold text-white mb-4">Core Routing (A/MX)</h3>
                        <ul class="space-y-3">
                            {% for r in infra %}{% if r['record_type'] in ['A', 'MX'] %}
                                <li class="p-3 bg-slate-900/50 rounded text-sm border border-slate-700">
                                    <div class="font-bold text-sky-400">{{ r['record_type'] }} Record</div>
                                    <div class="text-slate-300 font-mono mt-1">{{ r['value'] }}</div>
                                </li>
                            {% endif %}{% endfor %}
                        </ul>
                    </div>
                    <div class="bg-slate-800 rounded border border-slate-700 p-6">
                        <h3 class="text-lg font-semibold text-white mb-4">SaaS Integrations (TXT)</h3>
                        <ul class="space-y-3">
                            {% for r in infra %}{% if r['record_type'] == 'TXT' %}
                                <li class="p-3 bg-slate-900/50 rounded text-sm border border-slate-700">
                                    <div class="font-bold text-amber-400 mb-1 text-xs uppercase">{{ r['context'] }}</div>
                                    <div class="text-slate-400 font-mono text-xs break-all">{{ r['value'] }}</div>
                                </li>
                            {% endif %}{% endfor %}
                        </ul>
                    </div>
                </div>

                <div x-show="activeTab === 'issues'" style="display: none;">
                    <div class="bg-slate-800 rounded border border-rose-900 p-6">
                        <h2 class="text-xl font-bold text-white mb-6 flex items-center">
                            <svg class="w-6 h-6 text-rose-500 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path></svg>
                            Aggregated Security Findings
                        </h2>
                        
                        {% if not issues %}
                            <div class="text-emerald-400 bg-emerald-900/20 p-4 rounded border border-emerald-800/50 text-center">
                                No critical misconfigurations or dev environments detected during passive scan.
                            </div>
                        {% else %}
                            <ul class="space-y-4">
                                {% for issue in issues %}
                                <li class="p-4 bg-slate-900 rounded border-l-4 {% if issue['severity'] == 'High' %}border-rose-500{% else %}border-amber-500{% endif %}">
                                    <div class="flex justify-between items-start">
                                        <div>
                                            <h4 class="text-white font-medium">{{ issue['title'] }}</h4>
                                            <p class="text-slate-400 text-sm mt-1 font-mono">{{ issue['target'] }}</p>
                                        </div>
                                        <span class="px-2 py-1 text-xs rounded {% if issue['severity'] == 'High' %}bg-rose-500/10 text-rose-400 border border-rose-500/20{% else %}bg-amber-500/10 text-amber-400 border border-amber-500/20{% endif %}">
                                            {{ issue['severity'] }}
                                        </span>
                                    </div>
                                    <p class="text-xs text-slate-500 mt-2">Source Module: {{ issue['module'] }}</p>
                                </li>
                                {% endfor %}
                            </ul>
                        {% endif %}
                    </div>
                </div>

            </div>
        {% else %}
            <div class="text-center py-20 bg-slate-800/50 rounded-xl border border-slate-700 border-dashed">
                <svg class="mx-auto h-12 w-12 text-slate-500 mb-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"></path></svg>
                <h3 class="text-lg font-medium text-white mb-2">No Target Selected</h3>
                <p class="text-slate-400 text-sm">Run <code class="bg-slate-900 px-2 py-1 rounded text-sky-400 font-mono">python3 recon.py &lt;domain&gt;</code> in your terminal,<br>then select the output from the dropdown above.</p>
            </div>
        {% endif %}
    </div>
</body>
</html>
"""

def compile_issues(subdomains, certs, tech_stack):
    """Business logic to aggregate vulnerabilities from across all tables."""
    issues = []
    
    # 1. Flag Dev/Test Environments (High Value Targets)
    for sub in subdomains:
        if sub['environment'] == 'development':
            issues.append({
                "severity": "High",
                "title": "Development/Staging Environment Exposed",
                "target": sub['host'],
                "module": "cert_scraper / DNS"
            })
            
    # 2. Flag SSL Issues
    for cert in certs:
        if not cert['is_valid']:
            issues.append({
                "severity": "Medium",
                "title": "Invalid or Untrusted SSL Certificate",
                "target": cert['host'],
                "module": "ssl_checker"
            })
        elif cert['days_remaining'] < 30:
            issues.append({
                "severity": "Low",
                "title": f"Certificate Expiring Soon ({cert['days_remaining']} days)",
                "target": cert['host'],
                "module": "ssl_checker"
            })

    # 3. Flag Missing Security Headers from Tech Stack
    for tech in tech_stack:
        if tech['category'] == 'Security Vulnerability':
            issues.append({
                "severity": "Medium",
                "title": tech['technology'],
                "target": tech['host'] if tech['host'] else "Primary Domain",
                "module": "tech_fingerprinter"
            })

    return issues

@app.route("/")
def index():
    conn = get_db_connection()
    scans = conn.execute("SELECT id, target_domain, scan_time FROM scans ORDER BY scan_time DESC").fetchall()
    
    selected_scan_id = request.args.get('scan_id')
    selected_scan = None
    subdomains = infra = tech_stack = certs = issues = []

    if selected_scan_id:
        selected_scan = conn.execute("SELECT * FROM scans WHERE id = ?", (selected_scan_id,)).fetchone()
        if selected_scan:
            subdomains = conn.execute("SELECT * FROM subdomains WHERE scan_id = ? ORDER BY environment ASC, host ASC", (selected_scan_id,)).fetchall()
            infra = conn.execute("SELECT * FROM infrastructure WHERE scan_id = ?", (selected_scan_id,)).fetchall()
            tech_stack = conn.execute("SELECT * FROM tech_stack WHERE scan_id = ?", (selected_scan_id,)).fetchall()
            certs = conn.execute("SELECT * FROM certificates WHERE scan_id = ?", (selected_scan_id,)).fetchall()
            
            # Run the correlation engine before rendering
            issues = compile_issues(subdomains, certs, tech_stack)

    conn.close()
    
    return render_template_string(
        HTML_TEMPLATE, 
        scans=scans, 
        selected_scan_id=selected_scan_id,
        selected_scan=selected_scan,
        subdomains=subdomains,
        infra=infra,
        tech_stack=tech_stack,
        certs=certs,
        issues=issues
    )

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
