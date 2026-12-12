import json
import requests
from config import Config

def explain_alert_ai(log_content, log_type, severity, threat_score=None):
    """
    Sends log information to the local Ollama Llama 3 instance to get:
    - Explanation of the threat
    - Root cause analysis
    - Impact analysis
    - Recommended actions
    If Ollama is offline or unavailable, uses a local heuristic rules engine
    to build a comprehensive cybersecurity response.
    """
    prompt = (
        f"You are a Senior AI Security Analyst. Analyze this security alert:\n"
        f"- Log Type: {log_type}\n"
        f"- Severity: {severity}\n"
        f"- Threat Score: {threat_score or 'Unknown'}\n"
        f"- Raw Log Content: {log_content}\n\n"
        f"Generate a report with these exact section headers:\n"
        f"1. THREAT EXPLANATION: Describe the threat in simple terms suitable for small-medium business managers.\n"
        f"2. ROOT CAUSE ANALYSIS: Explain how or why this attack pattern occurred.\n"
        f"3. IMPACT ANALYSIS: What damage could happen if this attack succeeds?\n"
        f"4. RECOMMENDED ACTIONS: Step-by-step remediation procedures to mitigate/resolve the threat.\n"
        f"Keep the explanation clear, professional, and free of unnecessary technical jargon where possible."
    )
    
    payload = {
        "model": Config.OLLAMA_MODEL,
        "messages": [
            {"role": "user", "content": prompt}
        ],
        "stream": False,
        "options": {
            "temperature": 0.3
        }
    }
    
    try:
        response = requests.post(Config.OLLAMA_API_URL, json=payload, timeout=5)
        if response.status_code == 200:
            result = response.json()
            ai_text = result.get('message', {}).get('content', '')
            if ai_text:
                return ai_text
    except Exception as e:
        # Fallback to local detailed generator
        print(f"Ollama connection bypassed. Triggering offline fallback generator. Reason: {e}")
        
    return generate_offline_fallback_explanation(log_content, log_type, severity, threat_score)

def generate_offline_fallback_explanation(log_content, log_type, severity, threat_score):
    content_lower = log_content.lower()
    threat_score = threat_score or 50.0
    
    # Analyze keywords for specific explanation templates
    if "sql" in content_lower or "select" in content_lower or "union" in content_lower or "1=1" in content_lower:
        explanation = (
            "### THREAT EXPLANATION\n"
            "An attacker tried to perform a **SQL Injection (SQLi)** attack on your internal database. "
            "They attempted to inject database command characters into input fields (like username or query parameters) "
            "hoping the application would execute them directly. This is a common method for attackers to bypass "
            "login pages or steal sensitive database tables.\n\n"
            "### ROOT CAUSE ANALYSIS\n"
            "The web application has form fields or API parameters that take user input and concatenate it directly "
            "into database queries without proper parameterization or input sanitization. Attackers exploit this design "
            "vulnerability to run unauthorized SQL commands.\n\n"
            "### IMPACT ANALYSIS\n"
            "If successful, a SQL Injection attack can result in complete loss of database confidentiality and integrity. "
            "The attacker could read customer passwords, steal sensitive files, delete tables, or gain complete "
            "administrative control over your application server.\n\n"
            "### RECOMMENDED ACTIONS\n"
            "1. **Parameterize SQL Queries**: Re-engineer database queries using prepared statements/parameterized inputs.\n"
            "2. **Implement Input Validation**: Screen user inputs using strict allow-lists (e.g. alphanumeric only).\n"
            "3. **Deploy a Web Application Firewall (WAF)**: Active blocks on requests containing characters like `'`, `--`, and `/*`.\n"
            "4. **Restrict Database Permissions**: Limit the application database user account privileges to only the necessary tables."
        )
    elif "script" in content_lower or "alert(" in content_lower or "onerror" in content_lower or "xss" in content_lower:
        explanation = (
            "### THREAT EXPLANATION\n"
            "An attacker is trying to perform a **Cross-Site Scripting (XSS)** attack. "
            "They uploaded or submitted malicious HTML tags or Javascript code which they hope will be stored in your server "
            "and loaded by other employees or clients. XSS forces the user's browser to execute the hacker's scripts.\n\n"
            "### ROOT CAUSE ANALYSIS\n"
            "The web application accepts input (such as comments, profile fields, or logs) and renders it on pages "
            "without HTML-encoding special characters (like `<`, `>`, and `&`). This allows script tags to be parsed as code "
            "rather than simple text.\n\n"
            "### IMPACT ANALYSIS\n"
            "If an administrator or client views the infected page, the malicious script will run in their browser. "
            "The attacker could steal session cookies (session hijacking), redirect users to malicious login pages, "
            "or capture keypresses inside the web application.\n\n"
            "### RECOMMENDED ACTIONS\n"
            "1. **Encode HTML Output**: Ensure all user inputs are fully sanitized and HTML-encoded before displaying them on pages.\n"
            "2. **Implement Content Security Policy (CSP)**: Set headers restricting script sources to only trusted local URLs.\n"
            "3. **Set Cookie Flags**: Set `HttpOnly` and `Secure` attributes on session cookies so JavaScript cannot read them.\n"
            "4. **Sanitize Inputs**: Run inputs through a sanitization library (such as Bleach or DOMPurify) before processing."
        )
    elif "brute force" in content_lower or "failed ssh" in content_lower or "failed login" in content_lower or "lockout" in content_lower:
        explanation = (
            "### THREAT EXPLANATION\n"
            "A **Brute Force / Credential Stuffing** attack has been detected. "
            "An external IP address is rapidly sending different passwords or usernames to a login interface, "
            "attempting to guess a valid combination to break into the network.\n\n"
            "### ROOT CAUSE ANALYSIS\n"
            "The authentication endpoint does not restrict access rates, allowing an IP to execute unlimited login attempts "
            "in rapid succession. Furthermore, the system lacks multi-factor authentication, making single passwords the only "
            "barrier to compromise.\n\n"
            "### IMPACT ANALYSIS\n"
            "If the attacker guesses a correct password, they will gain legitimate login access to your organization's resources. "
            "This can lead to lateral movement, data theft, and deployment of ransomware.\n\n"
            "### RECOMMENDED ACTIONS\n"
            "1. **Enable Account Lockout**: Block login attempts after 5 failures for a specific username (SOAR has simulated this).\n"
            "2. **Block Attacking IP**: Configure Windows Firewall or Linux iptables to drop all traffic from the source IP address.\n"
            "3. **Enforce Strong Password Policy**: Require complex passwords that are resistant to wordlist-based guessing.\n"
            "4. **Implement Multi-Factor Authentication (MFA)**: Ensure that even cracked passwords require a second authentication token."
        )
    elif "anomaly" in content_lower or "off-hours" in content_lower or "data transfer" in content_lower:
        explanation = (
            "### THREAT EXPLANATION\n"
            "An **Insider Threat or Anomaly** has been detected by our Machine Learning engine. "
            "A user account (or device) is behaving in a way that deviates significantly from their historical baseline—"
            "specifically, logging in during unusual hours (e.g. 2:00 AM) or downloading an unusually large amount of data.\n\n"
            "### ROOT CAUSE ANALYSIS\n"
            "This behavior is flagged by our Isolation Forest anomaly detection model. The activity falls outside the normal "
            "clustering bounds for the user's business profile.\n\n"
            "### IMPACT ANALYSIS\n"
            "This could indicate a compromised employee account where an attacker is downloading databases (data exfiltration), "
            "or an insider threat (disgruntled employee) copying company IP before resigning.\n\n"
            "### RECOMMENDED ACTIONS\n"
            "1. **Verify Session Authenticity**: Contact the employee through secondary channels to verify if they initiated the access.\n"
            "2. **Revoke active sessions**: Terminate the active session tokens for this user in the admin panel.\n"
            "3. **Enable Rate Limits**: Limit data transfers per hour for standard roles.\n"
            "4. **Review Access Privileges**: Audit permissions to ensure this user operates under the principle of least privilege."
        )
    else:
        explanation = (
            f"### THREAT EXPLANATION\n"
            f"A suspicious event of type **{log_type}** was detected with a threat rating of {threat_score}/100. "
            f"The log contents contain abnormal formatting or markers suggesting potential threat activity.\n\n"
            f"### ROOT CAUSE ANALYSIS\n"
            f"The system received anomalous inputs or logs that matched risk categories. Detailed inspection "
            f"of the payload is required by SOC analysts.\n\n"
            f"### IMPACT ANALYSIS\n"
            f"Potential compromise of services or data access. Severity levels indicate a **{severity}** risk impact, "
            f"requiring investigation within standard SLA periods.\n\n"
            f"### RECOMMENDED ACTIONS\n"
            f"1. **Inspect Raw Logs**: Review complete trace logs leading up to this warning.\n"
            f"2. **Verify User Activity**: Confirm that the user IP matches their known work locations.\n"
            f"3. **Audit Host Health**: Run a malware scan on the target system."
        )
        
    return explanation
