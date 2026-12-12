import sqlite3
from datetime import datetime, timedelta
from config import Config
from modules.prevention_engine import block_ip_address, lock_compromised_user_account

def get_db_connection():
    return Config.get_db_connection()

def evaluate_bruteforce_attempts(username, source_ip):
    """
    Called upon a failed login attempt or during log ingestion.
    Inspects logs for brute-force patterns:
    - Check if the source IP has triggered >= 5 login failures in the last 5 minutes.
    - Check if the targeted username has >= 5 login failures.
    - If so, triggers auto-block/lock and registers alerts.
    """
    if not source_ip or source_ip in ["0.0.0.0", "127.0.0.1", "localhost"]:
        return False, "Bypassed local IP check"
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    five_mins_ago = (datetime.now() - timedelta(minutes=5)).strftime('%Y-%m-%d %H:%M:%S')
    
    # 1. Evaluate failures by Source IP
    cursor.execute('''
        SELECT COUNT(*) FROM log_entries 
        WHERE source_ip = ? 
          AND (log_type = 'Authentication' OR log_type = 'Employee Login')
          AND raw_content LIKE '%failed%'
          AND timestamp >= ?
    ''', (source_ip, five_mins_ago))
    ip_fails = cursor.fetchone()[0]
    
    ip_blocked = False
    user_locked = False
    actions = []
    
    if ip_fails >= 5:
        # Check if already blocked to avoid redundant runs
        cursor.execute("SELECT block_id FROM blocked_ips WHERE ip_address = ?", (source_ip,))
        if not cursor.fetchone():
            success, msg = block_ip_address(source_ip, reason=f"Brute-force protection: {ip_fails} failed logins in 5 mins", conn=conn)
            if success:
                ip_blocked = True
                actions.append(f"Blocked IP: {source_ip}")
                
    # 2. Evaluate failures by target Username
    if username and username != "unknown" and username != "admin":
        cursor.execute('''
            SELECT COUNT(*) FROM log_entries 
            WHERE username = ? 
              AND (log_type = 'Authentication' OR log_type = 'Employee Login')
              AND raw_content LIKE '%failed%'
              AND timestamp >= ?
        ''', (username, five_mins_ago))
        user_fails = cursor.fetchone()[0]
        
        # Also check failed attempts counter in users table
        cursor.execute("SELECT failed_attempts, account_locked FROM users WHERE username = ?", (username,))
        user_row = cursor.fetchone()
        
        db_fails = user_row['failed_attempts'] if user_row else 0
        is_locked = user_row['account_locked'] if user_row else 0
        
        total_fails = max(user_fails, db_fails)
        
        if total_fails >= Config.MAX_LOGIN_ATTEMPTS and not is_locked:
            success, msg = lock_compromised_user_account(username, reason=f"Brute-force lockout: {total_fails} authentication errors", conn=conn)
            if success:
                user_locked = True
                actions.append(f"Locked Account: {username}")
                
    # If blocks triggered, create alert and incident report
    if ip_blocked or user_locked:
        # Create log entry about the lockout/block
        summary_msg = f"SOAR Block: Brute force detected. {', '.join(actions)}"
        cursor.execute('''
            INSERT INTO log_entries (source_ip, destination_ip, username, log_type, raw_content, processed)
            VALUES (?, '127.0.0.1', ?, 'Authentication', ?, 1)
        ''', (source_ip, username or 'unknown', summary_msg))
        log_id = cursor.lastrowid
        
        # Create threat alert
        cursor.execute('''
            INSERT INTO threat_alerts (log_id, severity, threat_score, ai_explanation, ml_prediction, status)
            VALUES (?, 'Critical', 95.0, ?, '{"probability": 99.0, "risk": "Critical", "action": "Lock & Block"}', 'Active')
        ''', (log_id, f"The prevention engine automatically neutralized a brute force attack. Action: {summary_msg}"))
        alert_id = cursor.lastrowid
        
        # Create Incident Report
        cursor.execute('''
            INSERT INTO incident_reports (alert_id, pdf_path, recommendations)
            VALUES (?, ?, ?)
        ''', (alert_id, f"reports/incident_report_{alert_id}.pdf", 
              f"1. IP {source_ip} was blacklisted.\n2. Username {username} login credentials locked.\n3. Conduct log reviews for client terminals."))
        
        conn.commit()
        
        # Generate PDF
        try:
            from modules.pdf_generator import create_incident_report_pdf
            create_incident_report_pdf(alert_id)
        except Exception as e:
            print(f"Error compiling Brute-force PDF report: {e}")
            
    conn.close()
    return len(actions) > 0, actions
