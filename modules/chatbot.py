import json
import re
import requests
from datetime import datetime
from config import Config

def get_db_connection():
    return Config.get_db_connection()

# ─────────────────────────────────────────────
# Utility: Extract IP address(es) from message
# ─────────────────────────────────────────────
IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

def extract_ips(message):
    """Returns a list of IP addresses found in the message."""
    return IP_PATTERN.findall(message)

def extract_field_intent(message):
    """
    Detects which specific field the user is asking about.
    Returns a string like 'log_type', 'source_ip', 'destination_ip', 'timestamp', or None for all fields.
    """
    msg = message.lower()
    if "log type" in msg or "log_type" in msg or "type of" in msg:
        return "log_type"
    if "destination" in msg or "dst ip" in msg or "dest ip" in msg:
        return "destination_ip"
    if "source" in msg or "src ip" in msg:
        return "source_ip"
    if "time" in msg or "timestamp" in msg or "when" in msg:
        return "timestamp"
    if "severity" in msg:
        return "severity"
    if "reason" in msg:
        return "reason"
    if "status" in msg and ("alert" in msg or "threat" in msg):
        return "status"
    return None  # return all fields

# ─────────────────────────────────────────────
# Platform context summary
# ─────────────────────────────────────────────
def get_platform_context():
    """Compiles basic database stats to feed the AI assistant for contextual answers."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM threat_alerts WHERE status = 'Active'")
        active_alerts = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM blocked_ips")
        blocked_ips = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM incident_reports")
        total_incidents = cursor.fetchone()[0]

        cursor.execute("SELECT severity, COUNT(*) FROM threat_alerts GROUP BY severity")
        severities = {row['severity']: row['COUNT(*)'] for row in cursor.fetchall()}

        conn.close()
        return {
            "active_alerts": active_alerts,
            "blocked_ips": blocked_ips,
            "total_incidents": total_incidents,
            "severity_distribution": severities
        }
    except Exception:
        return {}

# ─────────────────────────────────────────────
# Query Handlers (IP-aware, field-aware)
# ─────────────────────────────────────────────
def handle_blocked_ips_query(ip_filter=None, field=None):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if ip_filter:
            cursor.execute(
                "SELECT ip_address, reason, blocked_at FROM blocked_ips WHERE ip_address = %s ORDER BY blocked_at DESC",
                (ip_filter,)
            )
        else:
            cursor.execute("SELECT ip_address, reason, blocked_at FROM blocked_ips ORDER BY blocked_at DESC LIMIT 50")
        rows = cursor.fetchall()
        conn.close()

        if not rows:
            if ip_filter:
                return f"IP `{ip_filter}` is **not** in the blocked list."
            return "No IP addresses are currently blocked on the firewall."

        # Specific field query for a single IP
        if ip_filter and field and len(rows) == 1:
            r = rows[0]
            if field == "reason":
                return f"**Block Reason for `{ip_filter}`:** {r['reason']}"
            if field == "timestamp":
                t = r['blocked_at'].strftime('%Y-%m-%d %H:%M:%S') if isinstance(r['blocked_at'], datetime) else str(r['blocked_at'])
                return f"**IP `{ip_filter}` was blocked at:** `{t}`"

        res = f"### Blocked IP: `{ip_filter}`\n\n" if ip_filter else "### Blocked IP Addresses\nCurrently active firewall blocks:\n\n"
        for r in rows:
            blocked_time = r['blocked_at'].strftime('%Y-%m-%d %H:%M:%S') if isinstance(r['blocked_at'], datetime) else str(r['blocked_at'])
            res += f"- **IP:** `{r['ip_address']}` | **Reason:** {r['reason']} | **Blocked At:** {blocked_time}\n"
        return res
    except Exception as e:
        return f"Error retrieving blocked IPs: {str(e)}"


def handle_threat_alerts_query(ip_filter=None, field=None):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if ip_filter:
            cursor.execute("""
                SELECT a.alert_id, a.severity, a.threat_score, a.status, l.source_ip, l.log_type, l.timestamp
                FROM threat_alerts a
                LEFT JOIN log_entries l ON a.log_id = l.log_id
                WHERE l.source_ip = %s
                ORDER BY a.threat_score DESC LIMIT 20
            """, (ip_filter,))
        else:
            cursor.execute("""
                SELECT a.alert_id, a.severity, a.threat_score, a.status, l.source_ip, l.log_type, l.timestamp
                FROM threat_alerts a
                LEFT JOIN log_entries l ON a.log_id = l.log_id
                ORDER BY a.threat_score DESC LIMIT 20
            """)
        rows = cursor.fetchall()
        conn.close()

        if not rows:
            if ip_filter:
                return f"No threat alerts found for IP `{ip_filter}`."
            return "No threat alerts are currently logged in the system."

        # Specific field query for a single IP
        if ip_filter and field and len(rows) == 1:
            r = rows[0]
            if field == "severity":
                return f"**Threat Severity for `{ip_filter}`:** `{r['severity']}`"
            if field == "status":
                return f"**Alert Status for `{ip_filter}`:** `{r['status']}`"
            if field == "log_type":
                return f"**Log Type for `{ip_filter}`:** `{r['log_type']}`"

        title = f"### Threat Alerts for `{ip_filter}`\n\n" if ip_filter else "### Threat Alerts\nTop active threat alerts:\n\n"
        res = title
        for r in rows:
            alert_time = r['timestamp'].strftime('%Y-%m-%d %H:%M:%S') if (r['timestamp'] and isinstance(r['timestamp'], datetime)) else str(r['timestamp'])
            res += (
                f"- **Alert #{r['alert_id']}** (Severity: `{r['severity']}` | Score: `{r['threat_score']}` | Status: `{r['status']}`)\n"
                f"  *Source IP*: `{r['source_ip']}` | *Log Type*: {r['log_type']} | *Time*: {alert_time}\n"
            )
        return res
    except Exception as e:
        return f"Error retrieving threat alerts: {str(e)}"


def handle_log_entries_query(ip_filter=None, field=None):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if ip_filter:
            cursor.execute(
                "SELECT log_id, source_ip, destination_ip, log_type, timestamp FROM log_entries WHERE source_ip = %s ORDER BY timestamp DESC",
                (ip_filter,)
            )
        else:
            cursor.execute(
                "SELECT log_id, source_ip, destination_ip, log_type, timestamp FROM log_entries ORDER BY timestamp DESC LIMIT 20"
            )
        rows = cursor.fetchall()
        conn.close()

        if not rows:
            if ip_filter:
                return f"No log entries found for IP `{ip_filter}`."
            return "No log entries found in the system database."

        # ── Specific field request for a specific IP ──
        if ip_filter and field:
            if field == "log_type":
                types = list({r['log_type'] for r in rows})  # unique types
                if len(types) == 1:
                    return f"The log type for IP `{ip_filter}` is **{types[0]}**."
                return f"IP `{ip_filter}` has the following log types: " + ", ".join(f"**{t}**" for t in types)
            if field == "destination_ip":
                dsts = list({r['destination_ip'] for r in rows if r['destination_ip']})
                return f"Destination IP(s) for `{ip_filter}`: " + ", ".join(f"`{d}`" for d in dsts)
            if field == "timestamp":
                times = [r['timestamp'].strftime('%Y-%m-%d %H:%M:%S') if isinstance(r['timestamp'], datetime) else str(r['timestamp']) for r in rows]
                return f"Log timestamps for IP `{ip_filter}`:\n" + "\n".join(f"- `{t}`" for t in times)

        # ── Full record(s) for a specific IP ──
        if ip_filter:
            res = f"### Log Entries for `{ip_filter}`\n\n"
        else:
            res = "### Uploaded Log Entries (Recent 20)\nMost recently ingested log entries:\n\n"

        for r in rows:
            log_time = r['timestamp'].strftime('%Y-%m-%d %H:%M:%S') if (r['timestamp'] and isinstance(r['timestamp'], datetime)) else str(r['timestamp'])
            res += (
                f"- **Log #{r['log_id']}** | Type: `{r['log_type']}`\n"
                f"  *Src IP*: `{r['source_ip']}` → *Dst IP*: `{r['destination_ip']}` | *Time*: {log_time}\n"
            )
        return res
    except Exception as e:
        return f"Error retrieving log entries: {str(e)}"


def handle_phishing_query():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT result_id, email_text, classification, confidence FROM phishing_results ORDER BY created_at DESC LIMIT 10")
        rows = cursor.fetchall()
        conn.close()
        if not rows:
            return "No phishing scan results found."
        res = "### Phishing Classification Results\nRecent phishing email scans:\n\n"
        for r in rows:
            truncated_text = r['email_text'][:60] + "..." if len(r['email_text']) > 60 else r['email_text']
            res += (
                f"- **Scan #{r['result_id']}** (Classification: **{r['classification']}** | "
                f"Confidence: `{r['confidence']*100:.1f}%`)\n"
                f"  *Snippet*: \"{truncated_text}\"\n"
            )
        return res
    except Exception as e:
        return f"Error retrieving phishing scans: {str(e)}"


def handle_threat_intel_query(ip_filter=None):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if ip_filter:
            cursor.execute(
                "SELECT indicator_type, indicator_value, severity FROM threat_intelligence WHERE indicator_value = %s",
                (ip_filter,)
            )
        else:
            cursor.execute("SELECT indicator_type, indicator_value, severity FROM threat_intelligence ORDER BY severity DESC LIMIT 30")
        rows = cursor.fetchall()
        conn.close()
        if not rows:
            if ip_filter:
                return f"No threat intelligence found for `{ip_filter}`."
            return "No threat intelligence indicators found."
        res = f"### Threat Intel for `{ip_filter}`\n\n" if ip_filter else "### Threat Intel Indicators of Compromise (IOCs)\n\n"
        for r in rows:
            res += f"- **Type:** `{r['indicator_type']}` | **Value:** `{r['indicator_value']}` | **Severity:** `{r['severity']}`\n"
        return res
    except Exception as e:
        return f"Error retrieving threat intelligence: {str(e)}"


# ─────────────────────────────────────────────
# Main Chatbot Entry Point
# ─────────────────────────────────────────────
def ask_security_chatbot(user_message, history=None):
    """
    Sends dialogue to the local Llama 3 model with local dashboard context.
    If offline, processes dialogue via search/response rules.
    """
    context = get_platform_context()

    # ── Extract any IP addresses and field intent from the message ──
    ips = extract_ips(user_message)
    ip_filter = ips[0] if ips else None
    field = extract_field_intent(user_message)
    msg_lower = user_message.lower()

    # ── Determine which database tables to query ──
    extra_context = ""

    if "blocked" in msg_lower or "banned" in msg_lower or "block list" in msg_lower:
        extra_context += "\n" + handle_blocked_ips_query(ip_filter=ip_filter, field=field)

    elif "alert" in msg_lower or "threat" in msg_lower:
        extra_context += "\n" + handle_threat_alerts_query(ip_filter=ip_filter, field=field)

    elif ("log" in msg_lower or "ingest" in msg_lower or "log type" in msg_lower) and ip_filter:
        # IP-specific log query (e.g., "log type of IP x.x.x.x")
        extra_context += "\n" + handle_log_entries_query(ip_filter=ip_filter, field=field)

    elif "log" in msg_lower or "ingest" in msg_lower:
        extra_context += "\n" + handle_log_entries_query()

    if "phish" in msg_lower:
        extra_context += "\n" + handle_phishing_query()

    if "intel" in msg_lower or "ioc" in msg_lower:
        extra_context += "\n" + handle_threat_intel_query(ip_filter=ip_filter)

    # If a specific IP was asked about but no category matched, do a broad IP search
    if ip_filter and not extra_context:
        log_res = handle_log_entries_query(ip_filter=ip_filter, field=field)
        alert_res = handle_threat_alerts_query(ip_filter=ip_filter, field=field)
        intel_res = handle_threat_intel_query(ip_filter=ip_filter)
        extra_context = f"\n{log_res}\n{alert_res}\n{intel_res}"

    prompt = (
        f"You are the SME Security Platform Virtual Assistant (AI SOC Analyst). "
        f"You are helping an administrator secure their SME network.\n"
        f"Active Platform Security State:\n"
        f"- Active Threat Alerts: {context.get('active_alerts', 0)}\n"
        f"- Blocked Attacker IPs: {context.get('blocked_ips', 0)}\n"
        f"- Total Logged Incidents: {context.get('total_incidents', 0)}\n"
        f"- Alert Severities: {json.dumps(context.get('severity_distribution', {}))}\n"
    )

    if extra_context:
        prompt += f"\nRelevant Database Query Results:\n{extra_context}\n"

    prompt += (
        f"\nUser Inquiry: \"{user_message}\"\n\n"
        f"Respond directly and precisely. "
        f"If the user asked about a specific IP address or field, answer ONLY for that IP/field using the Database Query Results. "
        f"Do NOT return data for other IPs. "
        f"If the user asks general cybersecurity questions, provide standard best practices."
    )

    payload = {
        "model": Config.OLLAMA_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {"temperature": 0.3}
    }

    try:
        response = requests.post(Config.OLLAMA_API_URL, json=payload, timeout=5)
        if response.status_code == 200:
            result = response.json()
            ai_text = result.get('message', {}).get('content', '')
            if ai_text:
                return ai_text
    except Exception as e:
        print(f"Ollama offline for chatbot. Using offline dialog matching. Reason: {e}")

    return get_offline_chatbot_response(user_message, context, extra_context)


# ─────────────────────────────────────────────
# Offline Fallback Responder
# ─────────────────────────────────────────────
def get_offline_chatbot_response(message, context, extra_context=""):
    msg = message.lower()

    # If we have real database results, return them directly
    if extra_context and extra_context.strip():
        return extra_context.strip()

    # Status / Dashboard summary
    if "status" in msg or "dashboard" in msg or "summary" in msg or "how is my" in msg:
        return (
            f"### Active Security System Summary\n"
            f"Status report as of **{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}**:\n\n"
            f"- **Active Threat Alerts:** `{context.get('active_alerts', 0)}` unresolved in queue\n"
            f"- **Banned IP Addresses:** `{context.get('blocked_ips', 0)}` active firewall blocks\n"
            f"- **SOAR Incidents:** `{context.get('total_incidents', 0)}` logged\n\n"
            f"Check the [Alerts Dashboard](/alerts) to review outstanding critical triggers."
        )

    elif "phishing" in msg or "email" in msg:
        return (
            "### Phishing Prevention\n\n"
            "1. **SPF / DKIM / DMARC** — authenticate your sending domain to block spoofing.\n"
            "2. **Security Awareness Training** — simulate phishing campaigns for staff.\n"
            "3. **Phishing Detector** — use the [Phishing Analysis Module](/upload_logs) (TF-IDF + Naive Bayes).\n"
            "4. **MFA** — stops credential-theft attacks even after a successful phish."
        )

    elif "sql injection" in msg or "sqli" in msg or "xss" in msg:
        return (
            "### Application Vulnerability Defense\n\n"
            "- **SQL Injection**: Use parameterized queries / prepared statements. Never concatenate user input into SQL strings.\n"
            "- **XSS**: HTML-encode all output, sanitize inputs, enforce a strict Content Security Policy (CSP)."
        )

    elif "brute force" in msg or "password" in msg:
        return (
            "### Brute-Force & Credential Defense\n\n"
            "1. Rate-limit login attempts and lock accounts after 5 failures.\n"
            "2. Enforce 12+ character passwords with complexity requirements.\n"
            "3. Deploy MFA on all administrative interfaces.\n"
            "4. Disable SSH password auth — use key-based authentication only."
        )

    elif "soar" in msg or "firewall" in msg or "prevent" in msg:
        return (
            "### SOAR & Firewall Automation\n\n"
            "- Threat score ≥ 75.0 triggers automated IP blocking via the SOAR prevention engine.\n"
            "- IPs are added to Windows Firewall rules / iptables chains automatically.\n"
            "- Simulation Mode logs firewall commands to the terminal without live execution — safe for testing."
        )

    else:
        return (
            f"### AI Security Analyst\n"
            f"I received: \"*{message}*\"\n\n"
            f"I can answer specific data questions or security advice. Try:\n"
            f"- \"*what is the log type of IP 198.51.100.42*\" → returns only that IP's log type\n"
            f"- \"*give me the blocked IP addresses*\" → lists firewall blocks\n"
            f"- \"*show threat alerts*\" → lists security incidents\n"
            f"- \"*phishing defense*\" or \"*SQL injection protection*\" → security advice"
        )
