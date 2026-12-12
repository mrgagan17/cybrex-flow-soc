import os
import sqlite3
import json
from config import Config
from modules.log_ingestion import process_file_upload
from modules.threat_detection import analyze_unprocessed_logs
from modules.malware_checker import check_file_reputation
from modules.phishing_detector import analyze_email_phishing

def get_db_connection():
    return Config.get_db_connection()

def print_header(title):
    print("\n" + "="*80)
    print(f" {title.upper()} ".center(80, "="))
    print("="*80)

def main():
    print_header("SME Shield Security Platform Simulator")
    print(f"Initializing simulation on database: {Config.DATABASE_PATH}\n")
    
    # 1. Ingest Web Server logs CSV
    print_header("Step 1: Ingesting Web Server Logs (CSV)")
    web_logs_path = os.path.join(Config.DATASETS_DIR, 'sample_web_logs.csv')
    print(f"Loading web logs from: {web_logs_path}")
    
    if os.path.exists(web_logs_path):
        count = process_file_upload(web_logs_path, 'csv')
        print(f"Ingested {count} log entries into SQLite log_entries table.")
    else:
        print("Error: sample_web_logs.csv not found!")
        return

    # 2. Ingest Brute-Force SSH logs TXT
    print_header("Step 2: Ingesting SSH Auth Logs (TXT)")
    bf_logs_path = os.path.join(Config.DATASETS_DIR, 'sample_brute_force.txt')
    print(f"Loading brute force logs from: {bf_logs_path}")
    
    if os.path.exists(bf_logs_path):
        count = process_file_upload(bf_logs_path, 'txt')
        print(f"Ingested {count} log lines into SQLite log_entries table.")
    else:
        print("Error: sample_brute_force.txt not found!")
        return

    # 3. Trigger SIEM Ingest and SOAR engines
    print_header("Step 3: Triggering SIEM & SOAR Threat Analyzers")
    print("Running batch threat correlations on all unprocessed logs...")
    alerts_created = analyze_unprocessed_logs()
    print(f"Analysis complete. Generated {alerts_created} security alert(s) in database.")

    # 4. Read generated Threat Alerts from Database
    print_header("Step 4: Threat Alerts Registry Review")
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT ta.alert_id, ta.severity, ta.threat_score, le.source_ip, le.username, le.log_type, le.raw_content
        FROM threat_alerts ta
        JOIN log_entries le ON ta.log_id = le.log_id
        ORDER BY ta.threat_score DESC
    ''')
    rows = cursor.fetchall()
    
    for row in rows:
        print(f"\n[ALERT #{row['alert_id']}] Severity: {row['severity']} | Threat Score: {row['threat_score']}%")
        print(f" - Source IP: {row['source_ip']} | Target Account: {row['username']}")
        print(f" - Log Category: {row['log_type']}")
        print(f" - Content Snippet: {row['raw_content'][:80]}...")

    # 5. Read SOAR Automated Mitigations from Database
    print_header("Step 5: SOAR Automated Containment Review")
    
    print("\n--- Banned IPs Registry ---")
    cursor.execute("SELECT * FROM blocked_ips")
    banned = cursor.fetchall()
    if banned:
        for b in banned:
            print(f" • Banned IP: {b['ip_address']} | Reason: {b['reason']} | Blocked At: {b['blocked_at']}")
    else:
        print(" No IPs currently banned.")
        
    print("\n--- Locked Employee Accounts ---")
    cursor.execute("SELECT username, email, role, account_locked FROM users WHERE account_locked = 1")
    locked = cursor.fetchall()
    if locked:
        for u in locked:
            print(f" • Locked Username: {u['username']} | Email: {u['email']} | Role: {u['role']}")
    else:
        print(" No user accounts locked.")

    print("\n--- Generated Incident PDF Reports ---")
    cursor.execute("SELECT * FROM incident_reports")
    incidents = cursor.fetchall()
    if incidents:
        for inc in incidents:
            print(f" • Incident: INC-{inc['report_id']} | PDF Path: {inc['pdf_path']} | Created: {inc['generated_at']}")
    else:
        print(" No incident reports generated.")
        
    # 6. Verify Malware Scanner Reputation Check
    print_header("Step 6: Malware Signature Reputation Check")
    eicar_hash = "44d88612fea8a8f36de82e1278abb02f3c9c323c15890e6855da1a2b09c1a2b0"
    clean_hash = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b"
    
    print(f"Scanning malicious test hash: {eicar_hash}")
    res_mal = check_file_reputation(eicar_hash, "eicar_test.com")
    print(f" - Status: {res_mal['status']} | Threat: {res_mal['threat_name']} | Recommendation: {res_mal['recommended_action']}")
    
    print(f"\nScanning clean test hash: {clean_hash}")
    res_clean = check_file_reputation(clean_hash, "safe_report.pdf")
    print(f" - Status: {res_clean['status']} | Verdict: {res_clean['recommended_action']}")

    # 7. Verify Phishing Classifier Check
    print_header("Step 7: Email Phishing Classification Check")
    with open(os.path.join(Config.DATASETS_DIR, 'sample_emails.json'), 'r') as f:
        emails = json.load(f)
        
    for item in emails:
        print(f"\nEvaluating subject: '{item['subject']}'")
        res = analyze_email_phishing(item['body'])
        print(f" - Classification: {res['classification']} | Confidence: {res['confidence']}%")
        print(f" - Reasoning: {res['reasoning']}")

    # 8. Verify Audit Logs Registry
    print_header("Step 8: System Audit Trails")
    cursor.execute("SELECT timestamp, action FROM audit_logs ORDER BY audit_id ASC")
    audits = cursor.fetchall()
    for aud in audits:
        print(f" [{aud['timestamp']}] {aud['action']}")

    conn.close()
    print_header("Simulation successfully completed")

if __name__ == '__main__':
    main()
