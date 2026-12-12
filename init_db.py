import pymysql
import os
import bcrypt
from datetime import datetime, timedelta
from config import Config

def get_db_connection():
    return Config.get_db_connection()

def build_schema():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        user_id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(255) UNIQUE NOT NULL,
        email VARCHAR(255) NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        role VARCHAR(50) NOT NULL, -- Admin, Security Analyst, Viewer
        failed_attempts INT DEFAULT 0,
        account_locked INT DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    ''')
    
    # Create log_entries table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS log_entries (
        log_id INT AUTO_INCREMENT PRIMARY KEY,
        source_ip VARCHAR(255),
        destination_ip VARCHAR(255),
        username VARCHAR(255),
        log_type VARCHAR(255) NOT NULL, -- Employee Login, Authentication, Email, Web Server, Application
        raw_content TEXT,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        processed INT DEFAULT 0
    )
    ''')
    
    # Create threat_alerts table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS threat_alerts (
        alert_id INT AUTO_INCREMENT PRIMARY KEY,
        log_id INT,
        severity VARCHAR(50) NOT NULL, -- Low, Medium, High, Critical
        threat_score REAL NOT NULL,
        ai_explanation TEXT,
        ml_prediction TEXT,
        status VARCHAR(50) DEFAULT 'Active', -- Active, Resolved, Investigating
        FOREIGN KEY (log_id) REFERENCES log_entries(log_id)
    )
    ''')
    
    # Create incident_reports table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS incident_reports (
        report_id INT AUTO_INCREMENT PRIMARY KEY,
        alert_id INT,
        generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        pdf_path VARCHAR(255),
        recommendations TEXT,
        FOREIGN KEY (alert_id) REFERENCES threat_alerts(alert_id)
    )
    ''')
    
    # Create blocked_ips table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS blocked_ips (
        block_id INT AUTO_INCREMENT PRIMARY KEY,
        ip_address VARCHAR(255) UNIQUE NOT NULL,
        reason TEXT,
        blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    ''')
    
    # Create phishing_results table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS phishing_results (
        result_id INT AUTO_INCREMENT PRIMARY KEY,
        email_text TEXT NOT NULL,
        classification VARCHAR(50) NOT NULL, -- Safe, Suspicious, Phishing
        confidence REAL NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    ''')
    
    # Create malware_hashes table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS malware_hashes (
        hash_id INT AUTO_INCREMENT PRIMARY KEY,
        sha256_hash VARCHAR(255) UNIQUE NOT NULL,
        malware_name VARCHAR(255) NOT NULL,
        severity VARCHAR(50) NOT NULL -- Low, Medium, High, Critical
    )
    ''')
    
    # Create anomaly_results table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS anomaly_results (
        anomaly_id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT,
        score REAL NOT NULL,
        risk_level VARCHAR(50) NOT NULL, -- Normal, Anomaly, Critical
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(user_id)
    )
    ''')
    
    # Create audit_logs table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS audit_logs (
        audit_id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT,
        action TEXT NOT NULL,
        timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(user_id)
    )
    ''')
    
    # Create threat_intelligence table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS threat_intelligence (
        indicator_id INT AUTO_INCREMENT PRIMARY KEY,
        indicator_type VARCHAR(50) NOT NULL, -- IP, Domain, Hash
        indicator_value VARCHAR(255) UNIQUE NOT NULL,
        severity VARCHAR(50) NOT NULL -- Low, Medium, High, Critical
    )
    ''')
    
    conn.commit()
    conn.close()
    print("Database schema successfully generated.")


def seed_data():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Seed default RBAC users
    default_users = [
        ('admin', 'admin@cybrexflow.in', 'Admin@123', 'Admin'),
        ('analyst', 'analyst@cybrexflow.in', 'Analyst@123', 'Security Analyst'),
        ('viewer', 'viewer@cybrexflow.in', 'Viewer@123', 'Viewer')
    ]
    
    for username, email, pwd, role in default_users:
        cursor.execute("SELECT user_id FROM users WHERE username = ?", (username,))
        if not cursor.fetchone():
            hashed = bcrypt.hashpw(pwd.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, role)
                VALUES (?, ?, ?, ?)
            ''', (username, email, hashed, role))
            print(f"Seeded user: {username} ({role})")
            
    # Seed default Threat Intelligence indicators
    threat_indicators = [
        ('IP', '198.51.100.42', 'Critical'),
        ('IP', '203.0.113.88', 'High'),
        ('IP', '185.220.101.5', 'High'),  # Simulated Tor Exit Node
        ('Domain', 'secure-bank-login-update.com', 'Critical'),
        ('Domain', 'malicious-invoice-download.net', 'High'),
        ('Domain', 'free-gift-card-rewards.org', 'Medium'),
        ('Hash', '44d88612fea8a8f36de82e1278abb02f3c9c323c15890e6855da1a2b09c1a2b0', 'Critical') # EICAR simulated malware
    ]
    
    for itype, ivalue, sev in threat_indicators:
        cursor.execute("SELECT indicator_id FROM threat_intelligence WHERE indicator_value = ?", (ivalue,))
        if not cursor.fetchone():
            cursor.execute('''
                INSERT INTO threat_intelligence (indicator_type, indicator_value, severity)
                VALUES (?, ?, ?)
            ''', (itype, ivalue, sev))
            
    # Seed default Malware hashes
    malware_records = [
        ('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'Empty Payload Test', 'Low'),
        ('44d88612fea8a8f36de82e1278abb02f3c9c323c15890e6855da1a2b09c1a2b0', 'EICAR Anti-Virus Test File', 'Critical'),
        ('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', 'WannaCry Ransomware Sim', 'Critical'),
        ('8f885e3cd92a14e9f7ee79d67a1515efbb08560032f3f77b7f1ec01c7a8f331b', 'Cobalt Strike Beacon Mock', 'High')
    ]
    
    for phash, mname, sev in malware_records:
        cursor.execute("SELECT hash_id FROM malware_hashes WHERE sha256_hash = ?", (phash,))
        if not cursor.fetchone():
            cursor.execute('''
                INSERT INTO malware_hashes (sha256_hash, malware_name, severity)
                VALUES (?, ?, ?)
            ''', (phash, mname, sev))

    # Seed some mock log entries, alerts, and incidents to populate the dashboard instantly
    now = datetime.now()
    mock_logs = [
        ('198.51.100.42', '192.168.1.10', 'root', 'Authentication', 'Failed SSH login attempts on main server from known malicious IP', now - timedelta(hours=3), 1),
        ('203.0.113.88', '192.168.1.15', 'jdoe', 'Web Server', 'POST /admin/upload SQL Injection payload detected in user-agent string', now - timedelta(hours=2), 1),
        ('192.168.1.25', '192.168.1.1', 'jsmith', 'Employee Login', 'Successful login from unexpected timezone or hour (03:15 AM)', now - timedelta(hours=1, minutes=30), 1),
        ('192.168.1.105', '172.217.16.142', 'billing', 'Application', 'Multiple rapid queries to sensitive client database table (150 requests/sec)', now - timedelta(minutes=45), 1),
        ('185.220.101.5', '192.168.1.10', 'admin', 'Authentication', 'Brute force attack: 20 failed login attempts in 1 minute', now - timedelta(minutes=10), 1)
    ]
    
    cursor.execute("SELECT count(*) FROM log_entries")
    if cursor.fetchone()[0] == 0:
        for ip_src, ip_dst, uname, ltype, raw, ts, proc in mock_logs:
            cursor.execute('''
                INSERT INTO log_entries (source_ip, destination_ip, username, log_type, raw_content, timestamp, processed)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (ip_src, ip_dst, uname, ltype, raw, ts.strftime('%Y-%m-%d %H:%M:%S'), proc))
            
        # Seed matching alerts
        mock_alerts = [
            (1, 'Critical', 95.0, 'Critical authentication failure from a known malicious threat intelligence IP address. Recommended immediate IP address blocking.', '{"probability": 0.98, "risk": "Critical", "action": "Automated IP Block"}'),
            (2, 'High', 85.0, 'SQL Injection vulnerability exploit attempt detected. Query parameters contain SELECT syntax in user fields.', '{"probability": 0.88, "risk": "High", "action": "Alert Analyst & Inspect Input Sanitization"}'),
            (3, 'Medium', 55.0, 'Anomaly behavior model flag: User logged in during off-hours. Score reflects departure from typical profile.', '{"probability": 0.45, "risk": "Medium", "action": "Verify user session"}'),
            (4, 'High', 78.0, 'Suspicious data exfiltration pattern. Inside source executing large batch queries exceeding baseline limits.', '{"probability": 0.76, "risk": "High", "action": "Temporarily Lock Account"}'),
            (5, 'Critical', 98.0, 'Brute force authentication incident. Multiple authentication attempts from an external IP Address.', '{"probability": 0.99, "risk": "Critical", "action": "Block IP & Notify Admin"}')
        ]
        for lid, sev, score, ai_exp, ml_pred in mock_alerts:
            cursor.execute('''
                INSERT INTO threat_alerts (log_id, severity, threat_score, ai_explanation, ml_prediction, status)
                VALUES (?, ?, ?, ?, ?, 'Active')
            ''', (lid, sev, score, ai_exp, ml_pred))
            
        # Seed matching incident reports
        # E.g. Alert 1 and Alert 5 are Critical.
        cursor.execute("INSERT INTO blocked_ips (ip_address, reason) VALUES ('198.51.100.42', 'Threat Intel match: SSH brute-force attack')")
        cursor.execute("INSERT INTO blocked_ips (ip_address, reason) VALUES ('185.220.101.5', 'SOAR Automated Prevention: Authentication brute force')")
        
        cursor.execute('''
            INSERT INTO incident_reports (alert_id, pdf_path, recommendations)
            VALUES (1, 'reports/incident_report_1.pdf', '1. Verify server auth logs.\n2. Confirm source IP 198.51.100.42 remains permanently blocked.\n3. Implement MFA on all SSH access.')
        ''')
        cursor.execute('''
            INSERT INTO incident_reports (alert_id, pdf_path, recommendations)
            VALUES (5, 'reports/incident_report_5.pdf', '1. Confirm IP 185.220.101.5 is blocked.\n2. Lock target user account if lock out did not trigger.\n3. Conduct audit on password complexity policies.')
        ''')
        
        # Seed some audit logs
        cursor.execute('''
            INSERT INTO audit_logs (user_id, action)
            VALUES (1, 'System initialized and database seeded.')
        ''')
        cursor.execute('''
            INSERT INTO audit_logs (user_id, action)
            VALUES (1, 'Automatically blocked IP 198.51.100.42 due to alert ID 1.')
        ''')
        cursor.execute('''
            INSERT INTO audit_logs (user_id, action)
            VALUES (1, 'Automatically blocked IP 185.220.101.5 due to alert ID 5.')
        ''')

    conn.commit()
    conn.close()
    print("Database seeding completed.")

if __name__ == '__main__':
    build_schema()
    seed_data()
