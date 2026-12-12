import sqlite3
import json
from datetime import datetime
from config import Config
from modules.ml_prediction import predict_web_attack
from modules.anomaly_detection import detect_user_anomaly
from modules.ai_explainer import explain_alert_ai
from modules.prevention_engine import execute_soar_automated_response

def get_db_connection():
    return Config.get_db_connection()

def analyze_single_log(log_id):
    """
    SIEM Core Analyzer.
    Loads a log entry, evaluates threat indicators, calls ML classifiers,
    calculates threat score/severity, requests AI summary, writes alerts,
    and executes automated prevention rules.
    """
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT * FROM log_entries WHERE log_id = ? AND processed = 0", (log_id,))
    log_row = cursor.fetchone()
    
    if not log_row:
        conn.close()
        return None
        
    source_ip = log_row['source_ip']
    username = log_row['username']
    log_type = log_row['log_type']
    raw_content = log_row['raw_content']
    
    # Base indicators
    threat_score = 0.0
    rules_triggered = []
    
    # 1. Threat Intelligence Lookup (IP / Domain / Hash matches)
    cursor.execute("SELECT severity FROM threat_intelligence WHERE indicator_value = ?", (source_ip,))
    ti_ip = cursor.fetchone()
    if ti_ip:
        severity = ti_ip['severity']
        rules_triggered.append(f"Threat Intel match for IP {source_ip} (Severity: {severity})")
        threat_score += 90.0 if severity == 'Critical' else 75.0 if severity == 'High' else 50.0
        
    # Check domain signatures in raw log contents
    cursor.execute("SELECT indicator_value, severity FROM threat_intelligence WHERE indicator_type = 'Domain'")
    ti_domains = cursor.fetchall()
    for row in ti_domains:
        domain = row['indicator_value']
        if domain in raw_content.lower():
            rules_triggered.append(f"Threat Intel match for Domain {domain} (Severity: {row['severity']})")
            threat_score += 90.0 if row['severity'] == 'Critical' else 70.0
            
    # Check hash signatures in raw log contents
    cursor.execute("SELECT indicator_value, severity FROM threat_intelligence WHERE indicator_type = 'Hash'")
    ti_hashes = cursor.fetchall()
    for row in ti_hashes:
        phash = row['indicator_value']
        if phash in raw_content.lower():
            rules_triggered.append(f"Threat Intel match for Malware Hash {phash}")
            threat_score += 95.0
            
    # 2. Signature Rules & Machine Learning Classifiers
    ml_prediction_json = "{}"
    
    if log_type == 'Web Server':
        # Invoke ML web classifier (Random Forest + Logistic Regression)
        pred = predict_web_attack(raw_content, log_type, source_ip)
        ml_prediction_json = json.dumps(pred)
        ml_prob = pred['probability']
        
        if ml_prob > 50.0:
            rules_triggered.append(f"ML Classifier: High web exploit probability ({ml_prob}%)")
            threat_score = max(threat_score, ml_prob)
            
        # SQL Injection / XSS regex rules
        sql_keywords = ["select", "union", "insert", "update", "delete", "drop", "1=1", "or 1=1"]
        xss_keywords = ["<script>", "javascript:", "onerror", "onload", "alert(", "<svg"]
        
        if any(x in raw_content.lower() for x in sql_keywords):
            rules_triggered.append("Signature Rule: SQL Injection characters detected")
            threat_score += 25.0
        if any(x in raw_content.lower() for x in xss_keywords):
            rules_triggered.append("Signature Rule: Cross-Site Scripting (XSS) payload detected")
            threat_score += 25.0
            
    elif log_type == 'Employee Login' or log_type == 'Authentication':
        # Retrieve user database info to run behavior anomalies
        cursor.execute("SELECT user_id, failed_attempts FROM users WHERE username = ?", (username,))
        user_row = cursor.fetchone()
        
        if user_row:
            uid = user_row['user_id']
            fails = user_row['failed_attempts']
            
            # Extract login hour from log timestamp
            try:
                log_hour = datetime.strptime(log_row['timestamp'], '%Y-%m-%d %H:%M:%S').hour
            except Exception:
                log_hour = datetime.now().hour
                
            # Invoke Isolation Forest behavioral checker
            anomaly_res = detect_user_anomaly(uid, login_hour=log_hour, failed_logins=fails)
            a_score = anomaly_res['anomaly_score']
            a_level = anomaly_res['risk_level']
            
            if a_level in ['Anomaly', 'Critical']:
                rules_triggered.append(f"ML Behavior Anomaly: flagged {a_level} (Score: {a_score})")
                threat_score = max(threat_score, a_score)
                
        # Brute force keywords
        if "failed" in raw_content.lower() or "unauthorized" in raw_content.lower() or "incorrect password" in raw_content.lower():
            threat_score += 15.0
            
    # Normalize threat score
    threat_score = min(100.0, threat_score)
    
    # 3. Determine Severity Level
    severity_level = "Low"
    if threat_score >= 85.0:
        severity_level = "Critical"
    elif threat_score >= 70.0:
        severity_level = "High"
    elif threat_score >= 40.0:
        severity_level = "Medium"
        
    alert_id = None
    
    # 4. Trigger AI Explainer if it exceeds Medium (threat_score >= 30)
    ai_explanation = "Low threat activity. Auto-monitoring active."
    if threat_score >= 30.0:
        ai_explanation = explain_alert_ai(raw_content, log_type, severity_level, threat_score)
        
    # Write to database if threat_score is notable (> 20.0 or threat intel match)
    if threat_score >= 20.0 or len(rules_triggered) > 0:
        # Create alert entry
        cursor.execute('''
            INSERT INTO threat_alerts (log_id, severity, threat_score, ai_explanation, ml_prediction, status)
            VALUES (?, ?, ?, ?, ?, 'Active')
        ''', (log_id, severity_level, threat_score, ai_explanation, ml_prediction_json))
        alert_id = cursor.lastrowid
        
        # 5. SOAR Automatic Response
        if threat_score >= Config.AUTO_PREVENT_THRESHOLD:
            # Trigger automatic containment
            threat_summary = f"{severity_level} Alert: {', '.join(rules_triggered) or log_type}"
            response = execute_soar_automated_response(alert_id, threat_score, source_ip, username, threat_summary, conn=conn)
            print(f"SOAR automated prevention triggered for Alert ID {alert_id}. Actions: {response['actions_executed']}")
            
    # Mark log as processed
    cursor.execute("UPDATE log_entries SET processed = 1 WHERE log_id = ?", (log_id,))
    
    conn.commit()
    conn.close()
    
    # Generate PDF report dynamically after committing outer transaction
    if alert_id and threat_score >= Config.AUTO_PREVENT_THRESHOLD:
        try:
            from modules.pdf_generator import create_incident_report_pdf
            create_incident_report_pdf(alert_id)
            print(f"Generated security incident PDF report for Alert ID {alert_id} successfully.")
        except Exception as e:
            print(f"Error compiling PDF report for Alert ID {alert_id}: {e}")
            
    return {
        "alert_id": alert_id,
        "threat_score": threat_score,
        "severity": severity_level,
        "rules": rules_triggered,
        "ai_explanation": ai_explanation
    }

def analyze_unprocessed_logs():
    """Runs a batch scan of all raw logs that have not yet been evaluated."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT log_id FROM log_entries WHERE processed = 0 ORDER BY log_id ASC")
    rows = cursor.fetchall()
    conn.close()
    
    alerts_created = 0
    for row in rows:
        res = analyze_single_log(row['log_id'])
        if res and res.get('alert_id'):
            alerts_created += 1
            
    return alerts_created
