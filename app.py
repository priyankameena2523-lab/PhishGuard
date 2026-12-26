"""PhishGuard: a small Flask app for practising phishing-email investigations.

The app uses rule-based checks, optional VirusTotal lookups, and a local
SQLite database to keep investigation history.
"""

from flask import Flask, request, send_file, redirect
from urllib.parse import urlparse
from email import policy
from email.parser import Parser
from email.utils import parseaddr
import ipaddress
import os
import re
import base64
import requests
from dotenv import load_dotenv
from html import escape
from io import BytesIO
from datetime import datetime, timezone
import json
import sqlite3

load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")

app = Flask(__name__)
DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard.db")

def get_db_connection():
    """Open a connection to the local investigation database."""
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection

def initialize_database():
    """Create the investigations table when the app is first run."""
    with get_db_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                risk TEXT NOT NULL,
                score INTEGER NOT NULL,
                url_count INTEGER NOT NULL,
                report_json TEXT NOT NULL
            )
        """)
        connection.commit()

def save_investigation(report_payload):
    """Store one completed investigation and return its case number."""
    with get_db_connection() as connection:
        cursor = connection.execute(
            "INSERT INTO investigations (created_at, risk, score, url_count, report_json) VALUES (?, ?, ?, ?, ?)",
            (report_payload["generated_at"], report_payload["risk"], report_payload["score"],
             len(report_payload["urls"]), json.dumps(report_payload, ensure_ascii=False))
        )
        connection.commit()
        return cursor.lastrowid

initialize_database()


# ---------------- VIRUSTOTAL CHECK ----------------

def check_virustotal(url):
    """Look up an existing URL report without submitting the URL to VirusTotal."""
    if not VT_API_KEY:
        return {"status": "error", "message": "VirusTotal API key not configured"}

    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        response = requests.get(
            api_url,
            headers={"x-apikey": VT_API_KEY},
            timeout=15
        )

        if response.status_code == 404:
            return {"status": "not_found", "message": "No existing report found for this URL"}
        if response.status_code in (401, 403):
            return {"status": "error", "message": "VirusTotal API key or access problem"}
        if response.status_code == 429:
            return {"status": "error", "message": "VirusTotal rate limit reached"}

        response.raise_for_status()
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]

        return {
            "status": "found",
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0))
        }
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return {"status": "error", "message": "Could not retrieve a valid VirusTotal report"}


# ---------------- URL ANALYSIS ----------------

def analyze_url(url):
    """Check a URL for a small set of suspicious URL characteristics."""
    findings = []
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            return ["Invalid URL or hostname missing"]

        try:
            ipaddress.ip_address(hostname)
            findings.append("URL uses an IP address instead of a domain name")
        except ValueError:
            pass

        if parsed.username or parsed.password:
            findings.append("URL contains embedded username or password")

        if parsed.port and parsed.port not in (80, 443):
            findings.append(f"URL uses a non-standard port: {parsed.port}")

        if parsed.scheme.lower() == "http":
            findings.append("URL uses HTTP rather than HTTPS")

        if not findings:
            findings.append("No configured URL warning patterns found")
    except ValueError:
        findings.append("Malformed URL")

    return findings


# ---------------- EMAIL HEADER ANALYSIS ----------------

def analyze_email_headers(header_text):
    """Read sender details and authentication results from pasted email headers."""
    results = {
        "from": "Not available",
        "reply_to": "Not available",
        "return_path": "Not available",
        "spf": "Not found",
        "dkim": "Not found",
        "dmarc": "Not found",
        "findings": []
    }

    if not header_text.strip():
        results["findings"].append("No email headers were provided.")
        return results

    try:
        headers = Parser(policy=policy.default).parsestr(header_text)

        sender = parseaddr(str(headers.get("From", "")))[1]
        reply_to = parseaddr(str(headers.get("Reply-To", "")))[1]
        return_path = parseaddr(str(headers.get("Return-Path", "")))[1]

        results["from"] = sender or "Not available"
        results["reply_to"] = reply_to or "Not available"
        results["return_path"] = return_path or "Not available"

        if sender and reply_to and "@" in sender and "@" in reply_to:
            sender_domain = sender.rsplit("@", 1)[1].lower()
            reply_domain = reply_to.rsplit("@", 1)[1].lower()
            if sender_domain != reply_domain:
                results["findings"].append(
                    "Warning: From and Reply-To domains do not match."
                )

        auth_results = " ".join(
            str(value) for value in headers.get_all("Authentication-Results", [])
        ).lower()

        for check in ("spf", "dkim", "dmarc"):
            match = re.search(
                rf"\b{check}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)",
                auth_results
            )
            if match:
                results[check] = match.group(1).upper()

        for check in ("spf", "dkim", "dmarc"):
            if results[check] in ("FAIL", "SOFTFAIL", "PERMERROR"):
                results["findings"].append(
                    f"Warning: {check.upper()} authentication result is {results[check]}."
                )

        if not results["findings"]:
            results["findings"].append(
                "No sender mismatch or authentication failure was detected in the supplied headers."
            )

    except Exception:
        results["findings"].append("Could not parse the supplied email headers.")

    return results


# ---------------- EMAIL CONTENT ANALYSIS ----------------

def analyze_email(email_text):
    """Apply the configured phrase and URL rules to an email body."""
    indicators = []
    text = email_text.lower()

    suspicious_phrases = [
        "urgent action required",
        "verify your account",
        "click here",
        "password expires",
        "confirm your password",
        "account suspended",
        "send your password"
    ]

    for phrase in suspicious_phrases:
        if phrase in text:
            indicators.append(f"Suspicious phrase found: {phrase}")

    words = email_text.split()
    urls = list(dict.fromkeys(
        word.strip(".,!?()<>\"'")
        for word in words
        if word.lower().startswith(("http://", "https://"))
    ))

    url_findings = []
    vt_results = []

    for url in urls:
        findings = analyze_url(url)
        vt_results.append(check_virustotal(url))
        for finding in findings:
            indicators.append(f"URL analysis: {finding}")
            url_findings.append(finding)

    if urls:
        indicators.append(f"Found {len(urls)} URL(s) to investigate.")

    score = 0
    if "urgent action required" in text:
        score += 20
    if "verify your account" in text or "confirm your password" in text:
        score += 25
    if "account suspended" in text or "password expires" in text:
        score += 20
    if "send your password" in text:
        score += 30

    for finding in url_findings:
        if "IP address instead of a domain" in finding:
            score += 25
        elif "HTTP rather than HTTPS" in finding:
            score += 15
        elif "non-standard port" in finding:
            score += 10
        elif "embedded username or password" in finding:
            score += 25

    score = min(score, 100)
    risk = "High" if score >= 60 else "Medium" if score >= 25 else "Low"

    return indicators, urls, score, risk, vt_results


# ---------------- HTML HELPERS ----------------

def make_virus_total_html(results):
    """Build the VirusTotal results section shown on the dashboard."""
    if not results:
        return '<div class="empty-state">No URLs were available for reputation checking.</div>'

    output = ""
    for index, result in enumerate(results, start=1):
        if result["status"] == "found":
            malicious = result["malicious"]
            suspicious = result["suspicious"]
            harmless = result["harmless"]
            undetected = result["undetected"]
            total = max(malicious + suspicious + harmless + undetected, 1)
            detections = malicious + suspicious

            if malicious:
                status_class, status_text = "danger", "Malicious detections found"
            elif suspicious:
                status_class, status_text = "warning", "Suspicious detections found"
            else:
                status_class, status_text = "safe", "No malicious detections reported"

            output += f"""
            <div class="vt-card">
                <div class="vt-heading">
                    <div><span class="small-label">URL REPORT {index}</span>
                    <h3>VirusTotal Analysis</h3></div>
                    <span class="status-pill {status_class}">{status_text}</span>
                </div>
                <div class="vt-summary">
                    <div class="vt-number"><strong>{detections}</strong><span>Flagged engines</span></div>
                    <div class="vt-number"><strong>{total}</strong><span>Total results</span></div>
                </div>
                <div class="stat-grid">
                    <div class="stat-box red"><span>Malicious</span><strong>{malicious}</strong></div>
                    <div class="stat-box orange"><span>Suspicious</span><strong>{suspicious}</strong></div>
                    <div class="stat-box green"><span>Harmless</span><strong>{harmless}</strong></div>
                    <div class="stat-box blue"><span>Undetected</span><strong>{undetected}</strong></div>
                </div>
                <p class="small-note">Detection ratio: {detections} / {total} engines</p>
            </div>"""
        else:
            message = escape(result.get("message", "No report available"))
            output += f"""
            <div class="vt-card">
                <span class="small-label">URL REPORT {index}</span>
                <h3>VirusTotal Analysis</h3>
                <p class="empty-state">{message}</p>
            </div>"""
    return output


def make_header_html(results):
    """Build the email-header findings section for the dashboard."""
    rows = [
        ("From", results["from"]),
        ("Reply-To", results["reply_to"]),
        ("Return-Path", results["return_path"]),
        ("SPF", results["spf"]),
        ("DKIM", results["dkim"]),
        ("DMARC", results["dmarc"])
    ]

    def result_class(value):
        value = value.upper()
        if value in ("FAIL", "SOFTFAIL", "PERMERROR"):
            return "danger"
        if value == "PASS":
            return "safe"
        return "neutral"

    row_html = "".join(
        f'<div class="header-row"><span>{escape(label)}</span>'
        f'<strong class="{result_class(value)}">{escape(value)}</strong></div>'
        for label, value in rows
    )
    findings_html = "".join(
        f"<li>{escape(item)}</li>" for item in results["findings"]
    )

    return f"""
    <div class="header-grid">{row_html}</div>
    <h4>Header investigation findings</h4>
    <ul class="evidence-list">{findings_html}</ul>
    <p class="small-note">Authentication results are read from the supplied Authentication-Results header. Missing results are not independently verified.</p>
    """


# ---------------- MAIN ROUTE ----------------

@app.route("/", methods=["GET", "POST"])
def home():
    """Show the analysis form and, after submission, its results."""
    email_text = ""
    header_text = ""
    indicators = []
    urls = []
    score = 0
    risk = ""
    vt_results = []
    header_results = None
    analyzed = False

    if request.method == "POST":
        email_text = request.form.get("email_text", "").strip()
        header_text = request.form.get("header_text", "").strip()

        if email_text:
            indicators, urls, score, risk, vt_results = analyze_email(email_text)
            header_results = analyze_email_headers(header_text)
            analyzed = True

    email_html = escape(email_text)
    header_html = escape(header_text)
    results_html = ""

    if analyzed:
        if risk == "High":
            risk_class, risk_message = "danger", "High risk - investigate carefully"
        elif risk == "Medium":
            risk_class, risk_message = "warning", "Medium risk - further investigation required"
        else:
            risk_class, risk_message = "safe", "Low risk - no major configured indicators found"

        evidence_html = "".join(f"<li>{escape(item)}</li>" for item in indicators)
        if not evidence_html:
            evidence_html = "<li>No configured indicators found.</li>"

        urls_html = "".join(
            f"<li><code>{escape(url)}</code></li>" for url in urls
        ) or "<li>No URLs found in this email.</li>"

        vt_html = make_virus_total_html(vt_results)
        header_result_html = make_header_html(header_results)

        report_payload = {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "email_content": email_text,
            "email_headers": header_text or "Not provided",
            "risk": risk,
            "score": score,
            "indicators": indicators,
            "urls": urls,
            "headers": header_results,
            "virustotal": vt_results
        }
        report_token = base64.urlsafe_b64encode(
            json.dumps(report_payload).encode("utf-8")
        ).decode("ascii")
        investigation_id = save_investigation(report_payload)

        results_html = f"""
        <section class="results-section" id="results">
            <div class="section-heading">
                <div><span class="small-label">ANALYSIS COMPLETE</span>
                <h2>Investigation Results</h2></div>
                <span class="status-pill {risk_class}">{risk} Risk</span>
            </div>

            <div class="overview-grid">
                <div class="metric-card">
                    <span class="metric-label">Preliminary Risk</span>
                    <strong class="risk-text {risk_class}">{risk.upper()}</strong>
                    <p>{risk_message}</p>
                </div>
                <div class="metric-card">
                    <span class="metric-label">Rule-based Risk Score</span>
                    <strong class="score-number">{score}<small>/100</small></strong>
                    <div class="progress-track"><div class="progress-fill {risk_class}" style="width:{score}%"></div></div>
                    <p>Based on configured email and URL rules</p>
                </div>
                <div class="metric-card">
                    <span class="metric-label">URLs Detected</span>
                    <strong class="score-number">{len(urls)}</strong>
                    <p>URLs extracted from email content</p>
                </div>
            </div>

            <div class="analysis-card">
                <div class="card-heading"><span class="card-icon">!</span><div>
                    <h3>Security Evidence</h3><p>Indicators identified during analysis</p>
                </div></div>
                <ul class="evidence-list">{evidence_html}</ul>
            </div>

            <div class="analysis-card">
                <div class="card-heading"><span class="card-icon">↗</span><div>
                    <h3>Extracted URLs</h3><p>Links identified in the email</p>
                </div></div>
                <ul class="url-list">{urls_html}</ul>
            </div>

            <div class="analysis-card">
                <div class="card-heading"><span class="card-icon">◈</span><div>
                    <h3>Email Header Investigation</h3><p>Sender identity and authentication results</p>
                </div></div>
                {header_result_html}
            </div>

            <div class="analysis-card">
                <div class="card-heading"><span class="card-icon">◈</span><div>
                    <h3>Threat Intelligence</h3><p>External URL reputation from VirusTotal</p>
                </div></div>
                {vt_html}
            </div>

            <form method="POST" action="/download-report" class="report-download-form">
                <input type="hidden" name="report_token" value="{escape(report_token)}">
                <button type="submit">↓ Download Investigation Report</button>
            </form>

            <div class="disclaimer">
                <strong>Investigation note</strong>
                <p>This is a preliminary screening tool. A low score or zero VirusTotal detections does not guarantee that an email or URL is safe. SPF, DKIM and DMARC values are parsed from supplied headers and are not independently verified.</p>
            </div>
        </section>
        """

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>PhishGuard | SOC Investigation</title>
        <style>
            * {{ box-sizing: border-box; }}
            body {{ margin:0; font-family:Arial,sans-serif; background:#070f1d; color:#e5edf8; line-height:1.6; }}
            .topbar {{ background:#0b172a; border-bottom:1px solid #203b5b; padding:18px 5%; display:flex; justify-content:space-between; align-items:center; gap:15px; }}
            .brand {{ display:flex; align-items:center; gap:12px; font-size:21px; font-weight:bold; }}
            .brand-icon {{ width:38px; height:38px; border-radius:10px; background:#153b70; display:grid; place-items:center; color:#7cb7ff; font-size:23px; }}
            .top-status {{ color:#86efac; font-size:13px; background:#102a25; padding:7px 13px; border-radius:20px; }}
            .top-actions {{ display:flex; align-items:center; gap:12px; flex-wrap:wrap; }}
            .history-link {{ color:#bfdbfe; text-decoration:none; font-size:13px; font-weight:bold; padding:8px 12px; border:1px solid #315477; border-radius:8px; }}
            .history-link:hover {{ background:#172c48; }}
            .history-table {{ width:100%; border-collapse:collapse; margin-top:18px; }}
            .history-table th,.history-table td {{ padding:13px 10px; border-bottom:1px solid #315477; text-align:left; font-size:13px; }}
            .history-table th {{ color:#a6d0ff; }}
            .history-table td {{ color:#dbeafe; }}
            .history-table a {{ color:#7cb7ff; font-weight:bold; text-decoration:none; }}
            .history-actions {{ display:flex; gap:12px; align-items:center; margin:18px 0; }}
            .back-link {{ color:#a6d0ff; text-decoration:none; }}
            .container {{ max-width:1150px; margin:35px auto; padding:0 20px; }}
            .hero {{ margin-bottom:25px; }}
            .eyebrow {{ color:#7cb7ff; font-size:12px; font-weight:bold; letter-spacing:2px; }}
            h1 {{ font-size:32px; margin:8px 0; }}
            .muted {{ color:#a8b8cc; }}
            .panel,.analysis-card {{ background:#12233a; border:1px solid #294766; border-radius:14px; padding:25px; margin-bottom:20px; }}
            .panel h2,.section-heading h2 {{ margin:0 0 8px; font-size:22px; }}
            textarea {{ display:block; width:100%; min-height:170px; resize:vertical; margin:12px 0 18px; padding:16px; border:1px solid #3b5e86; border-radius:9px; background:#0a1930; color:#e5edf8; font-family:Consolas,monospace; font-size:14px; line-height:1.6; }}
            textarea:focus {{ outline:2px solid #3478ff; border-color:#7cb7ff; }}
            button {{ border:0; border-radius:8px; background:#3478ff; color:white; padding:13px 22px; font-size:14px; font-weight:bold; cursor:pointer; }}
            button:hover {{ background:#2563eb; }}
            .section-heading {{ display:flex; justify-content:space-between; align-items:center; gap:15px; margin-bottom:20px; }}
            .small-label {{ display:block; color:#7cb7ff; font-size:11px; letter-spacing:1.4px; font-weight:bold; }}
            .overview-grid {{ display:grid; grid-template-columns:repeat(3,1fr); gap:15px; margin-bottom:20px; }}
            .metric-card {{ background:#172c48; border:1px solid #315477; padding:20px; border-radius:12px; }}
            .metric-label {{ color:#a8b8cc; font-size:13px; }}
            .score-number {{ display:block; font-size:34px; margin:10px 0; }}
            .score-number small {{ color:#a8b8cc; font-size:15px; }}
            .risk-text {{ display:block; font-size:25px; margin:10px 0; }}
            .metric-card p {{ color:#a8b8cc; font-size:12px; margin-bottom:0; }}
            .progress-track {{ height:8px; background:#315071; border-radius:10px; overflow:hidden; }}
            .progress-fill {{ height:100%; border-radius:10px; }}
            .danger {{ color:#f87171; }} .warning {{ color:#fbbf24; }} .safe {{ color:#4ade80; }} .neutral {{ color:#cbd5e1; }}
            .progress-fill.danger {{ background:#ef4444; }} .progress-fill.warning {{ background:#f59e0b; }} .progress-fill.safe {{ background:#22c55e; }}
            .status-pill {{ padding:7px 12px; border-radius:20px; font-size:12px; font-weight:bold; white-space:nowrap; background:#203b5b; }}
            .card-heading {{ display:flex; align-items:center; gap:13px; margin-bottom:15px; }}
            .card-heading h3 {{ margin:0; font-size:17px; }} .card-heading p {{ margin:2px 0 0; color:#a8b8cc; font-size:12px; }}
            .card-icon {{ background:#1b4778; color:#7cb7ff; width:37px; height:37px; display:grid; place-items:center; border-radius:9px; font-size:20px; }}
            .evidence-list li {{ padding:5px 0; color:#cbd5e1; font-size:14px; }}
            .url-list li {{ margin:8px 0; overflow-wrap:anywhere; }}
            code {{ color:#a6d0ff; background:#0a1930; padding:5px 8px; border-radius:5px; }}
            .vt-card {{ background:#0c1b31; border:1px solid #2b415c; border-radius:10px; padding:18px; margin-top:12px; }}
            .vt-heading {{ display:flex; justify-content:space-between; align-items:center; gap:12px; }}
            .vt-heading h3 {{ margin:5px 0; }}
            .vt-summary {{ display:flex; gap:35px; margin:20px 0; }}
            .vt-number strong {{ display:block; font-size:27px; }} .vt-number span {{ color:#a8b8cc; font-size:12px; }}
            .stat-grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:10px; }}
            .stat-box {{ padding:14px; border-radius:9px; background:#172c48; }}
            .stat-box span {{ display:block; font-size:12px; color:#cbd5e1; }} .stat-box strong {{ display:block; font-size:24px; margin-top:5px; }}
            .stat-box.red strong {{ color:#f87171; }} .stat-box.orange strong {{ color:#fbbf24; }} .stat-box.green strong {{ color:#4ade80; }} .stat-box.blue strong {{ color:#7cb7ff; }}
            .small-note {{ color:#a8b8cc; font-size:12px; margin-bottom:0; }}
            .empty-state {{ background:#172c48; padding:14px; border-radius:8px; color:#cbd5e1; font-size:13px; }}
            .header-grid {{ display:grid; grid-template-columns:repeat(2,1fr); gap:10px; }}
            .header-row {{ display:flex; justify-content:space-between; gap:12px; padding:12px 14px; background:#0c1b31; border:1px solid #315071; border-radius:8px; overflow-wrap:anywhere; }}
            .header-row span {{ color:#a8b8cc; }} .header-row strong {{ text-align:right; overflow-wrap:anywhere; }}
            .report-download-form {{ margin:20px 0; }}
            .disclaimer {{ border-left:3px solid #eab308; background:#282414; padding:14px 18px; border-radius:5px; color:#facc15; }}
            .disclaimer p {{ color:#cbd5e1; font-size:13px; margin-bottom:0; }}
            footer {{ text-align:center; padding:25px; color:#8095b2; font-size:12px; }}
            @media(max-width:700px) {{ .overview-grid,.header-grid {{ grid-template-columns:1fr; }} .stat-grid {{ grid-template-columns:repeat(2,1fr); }} .section-heading,.vt-heading {{ align-items:flex-start; flex-direction:column; }} h1 {{ font-size:25px; }} .container {{ margin-top:22px; }} }}
        </style>
    </head>
    <body>
        <header class="topbar">
            <div class="brand"><div class="brand-icon">⌑</div><span>PHISHGUARD</span></div>
            <div class="top-actions"><a class="history-link" href="/history">Investigation History</a><div class="top-status">● Investigation System</div></div>
        </header>
        <main class="container">
            <div class="hero">
                <span class="eyebrow">SECURITY OPERATIONS CENTER</span>
                <h1>Phishing Email Investigation</h1>
                <p class="muted">Analyze suspicious emails, identify threats and investigate URL reputation.</p>
            </div>
            <section class="panel">
                <h2>Email Analysis</h2>
                <p class="muted">Paste the suspicious email content and, if available, its original email headers.</p>
                <form method="POST">
                    <label for="email_text"><strong>Email content</strong></label>
                    <textarea id="email_text" name="email_text" placeholder="Paste suspicious email content here..." required>{email_html}</textarea>
                    <label for="header_text"><strong>Email Headers (Optional)</strong></label>
                    <textarea id="header_text" name="header_text" placeholder="Paste complete email headers here...">{header_html}</textarea>
                    <button type="submit">Analyze Email →</button>
                </form>
            </section>
            {results_html}
        </main>
        <footer>PHISHGUARD | Security Investigation &amp; Threat Intelligence<br>Educational SOC Analyst Project</footer>
    </body>
    </html>
    """


# ---------------- INVESTIGATION HISTORY ----------------

@app.route("/history", methods=["GET"])
def investigation_history():
    """List saved cases and apply the optional history filters."""
    # Optional filters: exact case number, risk level, and UTC date range.
    case_number = request.args.get("case", "").strip()
    risk_filter = request.args.get("risk", "").strip().title()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    conditions = []
    parameters = []
    if case_number:
        if not case_number.isdigit():
            case_number = ""
        else:
            conditions.append("id = ?")
            parameters.append(int(case_number))
    if risk_filter in ("High", "Medium", "Low"):
        conditions.append("risk = ?")
        parameters.append(risk_filter)
    else:
        risk_filter = ""
    if date_from:
        conditions.append("substr(created_at, 1, 10) >= ?")
        parameters.append(date_from)
    if date_to:
        conditions.append("substr(created_at, 1, 10) <= ?")
        parameters.append(date_to)

    sql = "SELECT id, created_at, risk, score, url_count FROM investigations"
    if conditions:
        sql += " WHERE " + " AND ".join(conditions)
    sql += " ORDER BY id DESC"
    with get_db_connection() as connection:
        records = connection.execute(sql, parameters).fetchall()

    rows = "".join(
        f"<tr><td>#{row['id']}</td><td>{escape(row['created_at'])}</td>"
        f"<td class='{('danger' if row['risk'] == 'High' else 'warning' if row['risk'] == 'Medium' else 'safe')}'><b>{escape(row['risk'])}</b></td>"
        f"<td>{row['score']}/100</td><td>{row['url_count']}</td>"
        f"<td><a href='/history/{row['id']}'>View details</a></td>"
        f"<td><form method='POST' action='/history/{row['id']}/delete' onsubmit='return confirm(&#39;Delete case #{row['id']}? This cannot be undone.&#39;);'><button class='delete-btn' type='submit'>Delete</button></form></td></tr>"
        for row in records
    )
    if not rows:
        rows = "<tr><td colspan='7'>No investigations match these filters.</td></tr>"

    return f"""<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>
    <title>PhishGuard | Investigation History</title><style>
    body{{margin:0;background:#070f1d;color:#e5edf8;font:15px Arial,sans-serif;line-height:1.6}}
    header{{background:#0b172a;border-bottom:1px solid #203b5b;padding:18px 5%;font-weight:bold}}
    main{{max-width:1200px;margin:38px auto;padding:0 20px}}
    .panel{{background:#12233a;border:1px solid #294766;border-radius:14px;padding:24px;overflow-x:auto}}
    h1{{margin-top:0}}p,.muted{{color:#a8b8cc}}
    .history-table{{width:100%;border-collapse:collapse;margin-top:18px;min-width:850px}}
    th,td{{padding:13px 10px;border-bottom:1px solid #315477;text-align:left;font-size:13px}}th{{color:#a6d0ff}}
    a{{color:#7cb7ff;text-decoration:none;font-weight:bold}}.danger{{color:#f87171}}.warning{{color:#fbbf24}}.safe{{color:#4ade80}}
    .back{{display:inline-block;margin-bottom:18px}}
    .filters{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;align-items:end;margin:20px 0}}
    label{{display:block;color:#b7c7da;font-size:12px;margin-bottom:5px}}
    input,select{{width:100%;padding:11px;background:#0a1930;color:#e5edf8;border:1px solid #3b5e86;border-radius:7px}}
    .filter-actions{{display:flex;gap:8px;align-items:center}}
    .filter-btn,.delete-btn{{border:0;border-radius:7px;padding:10px 14px;font-weight:bold;cursor:pointer}}
    .filter-btn{{background:#3478ff;color:white}}.clear-btn{{color:#a6d0ff}}
    .delete-btn{{background:#54232b;color:#fecaca;padding:7px 10px}}
    @media(max-width:600px){{.panel{{padding:16px}}}}
    </style></head><body><header>PHISHGUARD | Investigation System</header><main>
    <a class='back' href='/'>← Back to Email Analysis</a><section class='panel'><h1>Investigation History</h1>
    <p>Previously analysed emails saved locally on this computer. Dates are shown in UTC.</p>
    <form class='filters' method='GET' action='/history'>
      <div><label for='case'>Case number</label><input id='case' name='case' type='number' min='1' placeholder='e.g. 2' value='{escape(case_number)}'></div>
      <div><label for='risk'>Risk level</label><select id='risk' name='risk'><option value=''>All risk levels</option><option value='High' {'selected' if risk_filter == 'High' else ''}>High</option><option value='Medium' {'selected' if risk_filter == 'Medium' else ''}>Medium</option><option value='Low' {'selected' if risk_filter == 'Low' else ''}>Low</option></select></div>
      <div><label for='date_from'>From date (UTC)</label><input id='date_from' name='date_from' type='date' value='{escape(date_from)}'></div>
      <div><label for='date_to'>To date (UTC)</label><input id='date_to' name='date_to' type='date' value='{escape(date_to)}'></div>
      <div class='filter-actions'><button class='filter-btn' type='submit'>Search / Filter</button><a class='clear-btn' href='/history'>Clear</a></div>
    </form>
    <p class='muted'>Showing {len(records)} matching investigation(s).</p>
    <table class='history-table'><thead><tr><th>Case</th><th>Date (UTC)</th><th>Risk</th><th>Score</th><th>URLs</th><th>Details</th><th>Delete</th></tr></thead>
    <tbody>{rows}</tbody></table></section></main></body></html>"""


@app.route("/history/<int:investigation_id>/delete", methods=["POST"])
def delete_investigation(investigation_id):
    """Delete one saved case from the local database."""
    with get_db_connection() as connection:
        cursor = connection.execute(
            "DELETE FROM investigations WHERE id = ?", (investigation_id,)
        )
        connection.commit()
    if cursor.rowcount == 0:
        return "Investigation not found.", 404
    return redirect("/history")

@app.route("/history/<int:investigation_id>")
def view_historical_investigation(investigation_id):
    """Display the saved evidence and results for one case."""
    with get_db_connection() as connection:
        record = connection.execute(
            "SELECT report_json FROM investigations WHERE id = ?", (investigation_id,)
        ).fetchone()
    if record is None:
        return "Investigation not found.", 404
    report = json.loads(record["report_json"])
    safe = lambda value: escape(str(value if value is not None else ""))
    evidence = "".join(f"<li>{safe(item)}</li>" for item in report.get("indicators", [])) or "<li>No configured indicators.</li>"
    urls = "".join(f"<li><code>{safe(item)}</code></li>" for item in report.get("urls", [])) or "<li>No URLs extracted.</li>"
    headers = report.get("headers") or {}
    header_rows = "".join(
        f"<tr><th>{safe(label)}</th><td>{safe(headers.get(key, 'Not available'))}</td></tr>"
        for label, key in [("From", "from"), ("Reply-To", "reply_to"), ("Return-Path", "return_path"), ("SPF", "spf"), ("DKIM", "dkim"), ("DMARC", "dmarc")]
    )
    header_findings = "".join(f"<li>{safe(item)}</li>" for item in headers.get("findings", [])) or "<li>No header findings recorded.</li>"
    vt_rows = []
    for index, result in enumerate(report.get("virustotal", []), start=1):
        if result.get("status") == "found":
            vt_rows.append(f"<tr><td>{index}</td><td>{int(result.get('malicious', 0))}</td><td>{int(result.get('suspicious', 0))}</td><td>{int(result.get('harmless', 0))}</td><td>{int(result.get('undetected', 0))}</td></tr>")
        else:
            vt_rows.append(f"<tr><td>{index}</td><td colspan='4'>{safe(result.get('message', 'No report available'))}</td></tr>")
    vt_table = "".join(vt_rows) or "<tr><td colspan='5'>No URL reputation results were recorded.</td></tr>"
    token = base64.urlsafe_b64encode(json.dumps(report).encode("utf-8")).decode("ascii")
    return f"""<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>
    <title>PhishGuard | Case #{investigation_id}</title><style>body{{font:15px Arial,sans-serif;color:#172033;max-width:900px;margin:35px auto;padding:0 22px;line-height:1.55}}h1,h2{{color:#12345a}}.meta{{background:#f1f5f9;padding:14px;border-radius:8px}}table{{border-collapse:collapse;width:100%;margin:12px 0 24px}}td,th{{border:1px solid #cbd5e1;padding:9px;text-align:left}}th{{background:#eaf0f7}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f8fafc;padding:12px}}button{{background:#3478ff;color:white;border:0;border-radius:7px;padding:12px 18px;font-weight:bold;cursor:pointer}}a{{color:#3478ff}}</style></head><body>
    <p><a href='/history'>← Back to Investigation History</a></p><h1>PHISHGUARD — Case #{investigation_id}</h1>
    <div class='meta'><b>Date:</b> {safe(report.get('generated_at'))}<br><b>Risk:</b> {safe(report.get('risk'))}<br><b>Score:</b> {int(report.get('score', 0))}/100</div>
    <form method='POST' action='/download-report' style='margin:18px 0'><input type='hidden' name='report_token' value='{escape(token)}'><button type='submit'>Download this investigation report</button></form>
    <h2>Security Evidence</h2><ul>{evidence}</ul><h2>Extracted URLs</h2><ul>{urls}</ul>
    <h2>Email Header Investigation</h2><table>{header_rows}</table><ul>{header_findings}</ul>
    <h2>VirusTotal Results</h2><table><tr><th>URL #</th><th>Malicious</th><th>Suspicious</th><th>Harmless</th><th>Undetected</th></tr>{vt_table}</table>
    <h2>Submitted Email Content</h2><pre>{safe(report.get('email_content', ''))}</pre>
    <h2>Submitted Email Headers</h2><pre>{safe(report.get('email_headers', 'Not provided'))}</pre>
    <p><a href='/history'>Back to history</a> · <a href='/'>New analysis</a></p></body></html>"""


# ---------------- DOWNLOADABLE INVESTIGATION REPORT ----------------

@app.route("/download-report", methods=["POST"])
def download_report():
    """Create a downloadable HTML report from the submitted report data."""
    token = request.form.get("report_token", "")
    try:
        padded_token = token + ("=" * (-len(token) % 4))
        report = json.loads(base64.urlsafe_b64decode(padded_token).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return "Invalid or expired report data. Please analyse the email again.", 400

    def safe(value):
        return escape(str(value if value is not None else ""))

    evidence = "".join(f"<li>{safe(item)}</li>" for item in report.get("indicators", [])) or "<li>No configured indicators found.</li>"
    url_rows = "".join(f"<li><code>{safe(item)}</code></li>" for item in report.get("urls", [])) or "<li>No URLs extracted.</li>"
    header_data = report.get("headers") or {}
    header_rows = "".join(
        f"<tr><th>{safe(label)}</th><td>{safe(header_data.get(key, 'Not available'))}</td></tr>"
        for label, key in [("From", "from"), ("Reply-To", "reply_to"), ("Return-Path", "return_path"), ("SPF", "spf"), ("DKIM", "dkim"), ("DMARC", "dmarc")]
    )
    header_findings = "".join(f"<li>{safe(item)}</li>" for item in header_data.get("findings", [])) or "<li>No header findings.</li>"

    vt_sections = []
    for index, result in enumerate(report.get("virustotal", []), start=1):
        if result.get("status") == "found":
            vt_sections.append(
                f"<tr><td>{index}</td><td>{result.get('malicious', 0)}</td>"
                f"<td>{result.get('suspicious', 0)}</td><td>{result.get('harmless', 0)}</td>"
                f"<td>{result.get('undetected', 0)}</td></tr>"
            )
        else:
            vt_sections.append(f"<tr><td>{index}</td><td colspan='4'>{safe(result.get('message', 'No report available'))}</td></tr>")
    vt_table = "".join(vt_sections) or "<tr><td colspan='5'>No URL reputation results.</td></tr>"

    document = f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhishGuard Investigation Report</title>
<style>body{{font:15px Arial,sans-serif;color:#172033;max-width:900px;margin:35px auto;padding:0 22px;line-height:1.55}}h1,h2{{color:#12345a}}.meta,.note{{background:#f1f5f9;padding:14px;border-radius:8px}}.risk{{font-size:22px;font-weight:bold;color:{'#b91c1c' if report.get('risk') == 'High' else '#a16207' if report.get('risk') == 'Medium' else '#15803d'}}}table{{border-collapse:collapse;width:100%;margin:12px 0 24px}}td,th{{border:1px solid #cbd5e1;padding:9px;text-align:left}}th{{background:#eaf0f7}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f8fafc;padding:12px;border:1px solid #e2e8f0;border-radius:7px}}code{{overflow-wrap:anywhere}}.note{{margin-top:24px;font-size:13px}}@media print{{body{{margin:12mm;max-width:none}}}}</style></head>
<body><h1>PHISHGUARD</h1><h2>Phishing Email Investigation Report</h2>
<div class="meta"><b>Generated:</b> {safe(report.get('generated_at'))}<br><b>Assessment:</b> <span class="risk">{safe(report.get('risk'))} Risk</span><br><b>Rule-based score:</b> {int(report.get('score', 0))}/100</div>
<h2>1. Security Evidence</h2><ul>{evidence}</ul>
<h2>2. Extracted URLs</h2><ul>{url_rows}</ul>
<h2>3. Email Header Investigation</h2><table>{header_rows}</table><ul>{header_findings}</ul>
<h2>4. VirusTotal Results</h2><table><tr><th>URL #</th><th>Malicious</th><th>Suspicious</th><th>Harmless</th><th>Undetected</th></tr>{vt_table}</table>
<h2>5. Submitted Email Content</h2><pre>{safe(report.get('email_content', ''))}</pre>
<h2>6. Submitted Email Headers</h2><pre>{safe(report.get('email_headers', 'Not provided'))}</pre>
<div class="note"><b>Analyst note:</b> This is a preliminary educational screening report, not a definitive verdict. Rule-based scoring is based on configured patterns. VirusTotal results reflect the available report at analysis time. SPF, DKIM and DMARC values are parsed from supplied Authentication-Results headers and are not independently verified. A low score or zero detections does not prove an email or URL is safe.</div>
</body></html>'''
    output = BytesIO(document.encode("utf-8"))
    filename = "PhishGuard_Investigation_Report.html"
    return send_file(output, mimetype="text/html", as_attachment=True, download_name=filename)


if __name__ == "__main__":
    app.run(debug=True)
