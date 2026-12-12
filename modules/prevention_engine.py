import os
import sqlite3
import subprocess
import platform
from datetime import datetime
from config import Config

def get_db_connection():
    return Config.get_db_connection()

def block_ip_address(ip_address, reason="SOAR Auto Block", conn=None):
    """
    Blocks an IP address by adding it to the blocked_ips table and 
    executing a firewall command if Simulation Mode is disabled.
    """
    if not ip_address or ip_address in ["0.0.0.0", "127.0.0.1", "localhost"]:
        return False, "Cannot block localhost/local loopback IPs"
        
    close_conn = False
    if conn is None:
        conn = get_db_connection()
        close_conn = True
        
    cursor = conn.cursor()
    
    # Check if already blocked
    cursor.execute("SELECT block_id FROM blocked_ips WHERE ip_address = ?", (ip_address,))
    if cursor.fetchone():
        if close_conn:
            conn.close()
        return True, "IP is already blocked."
        
    # Add to DB
    cursor.execute('''
        INSERT INTO blocked_ips (ip_address, reason, blocked_at)
        VALUES (?, ?, ?)
    ''', (ip_address, reason, datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
    
    # Audit log
    cursor.execute('''
        INSERT INTO audit_logs (user_id, action)
        VALUES (1, ?)
    ''', (f"Blocked IP: {ip_address}. Reason: {reason}",))
    
    if close_conn:
        conn.commit()
        conn.close()
    
    # Firewall execution
    os_type = platform.system()
    cmd = ""
    
    if os_type == "Windows":
        cmd = f'netsh advfirewall firewall add rule name="SME_BLOCK_{ip_address}" dir=in action=block remoteip={ip_address}'
    else:  # Linux / Unix
        cmd = f'sudo iptables -A INPUT -s {ip_address} -j DROP'
        
    if Config.SIMULATION_MODE:
        print(f"[SIMULATION MODE] Executing firewall command: {cmd}")
        return True, f"IP blocked in simulation mode. Command logged: {cmd}"
    else:
        try:
            result = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if result.returncode == 0:
                return True, f"IP blocked via active firewall rule. Output: {result.stdout.strip()}"
            else:
                return False, f"Firewall command failed: {result.stderr.strip()}"
        except Exception as e:
            return False, f"Error executing firewall command: {str(e)}"

def unblock_ip_address(ip_address, conn=None):
    """Removes an IP block from the database and deletes the firewall rule."""
    close_conn = False
    if conn is None:
        conn = get_db_connection()
        close_conn = True
        
    cursor = conn.cursor()
    
    cursor.execute("SELECT block_id FROM blocked_ips WHERE ip_address = ?", (ip_address,))
    if not cursor.fetchone():
        if close_conn:
            conn.close()
        return False, "IP is not blocked."
        
    # Delete from DB
    cursor.execute("DELETE FROM blocked_ips WHERE ip_address = ?", (ip_address,))
    
    # Audit log
    cursor.execute('''
        INSERT INTO audit_logs (user_id, action)
        VALUES (1, ?)
    ''', (f"Unblocked IP: {ip_address}",))
    
    if close_conn:
        conn.commit()
        conn.close()
    
    os_type = platform.system()
    cmd = ""
    
    if os_type == "Windows":
        cmd = f'netsh advfirewall firewall delete rule name="SME_BLOCK_{ip_address}"'
    else:  # Linux / Unix
        cmd = f'sudo iptables -D INPUT -s {ip_address} -j DROP'
        
    if Config.SIMULATION_MODE:
        print(f"[SIMULATION MODE] Executing firewall unblock command: {cmd}")
        return True, "IP unblocked in simulation mode."
    else:
        try:
            result = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if result.returncode == 0:
                return True, "IP unblocked via active firewall rule removal."
            else:
                return False, f"Firewall command failed: {result.stderr.strip()}"
        except Exception as e:
            return False, f"Error removing firewall rule: {str(e)}"

def lock_compromised_user_account(username, reason="SOAR Automated Account Lockout", conn=None):
    """Locks a user account inside the database."""
    close_conn = False
    if conn is None:
        conn = get_db_connection()
        close_conn = True
        
    cursor = conn.cursor()
    
    cursor.execute("SELECT user_id, role, account_locked FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    
    if not row:
        if close_conn:
            conn.close()
        return False, f"User '{username}' not found."
        
    if row['role'] == 'Admin':
        if close_conn:
            conn.close()
        return False, "Cannot automatically lock Administrator accounts."
        
    if row['account_locked'] == 1:
        if close_conn:
            conn.close()
        return True, "Account is already locked."
        
    # Update status
    cursor.execute("UPDATE users SET account_locked = 1 WHERE user_id = ?", (row['user_id'],))
    
    # Log Audit
    cursor.execute('''
        INSERT INTO audit_logs (user_id, action)
        VALUES (?, ?)
    ''', (row['user_id'], f"Account locked automatically. Reason: {reason}"))
    
    if close_conn:
        conn.commit()
        conn.close()
    return True, f"Account '{username}' locked successfully."

def execute_soar_automated_response(alert_id, threat_score, log_ip, username, threat_summary, conn=None):
    """
    SOAR Orchestrator Playbook. Runs when a threat score exceeds the auto threshold.
    """
    close_conn = False
    if conn is None:
        conn = get_db_connection()
        close_conn = True
        
    actions_taken = []
    
    # 1. Block IP (using shared conn)
    if log_ip and log_ip != "0.0.0.0" and log_ip != "127.0.0.1":
        success, msg = block_ip_address(log_ip, reason=f"SOAR Auto prevention for threat alert {alert_id}", conn=conn)
        if success:
            actions_taken.append(f"Blocked Source IP: {log_ip}")
            
    # 2. Lock Account (using shared conn)
    if username and username != "unknown" and username != "root" and username != "admin":
        success, msg = lock_compromised_user_account(username, reason=f"SOAR Auto-Lock: {threat_summary}", conn=conn)
        if success:
            actions_taken.append(f"Locked Account: {username}")
            
    # 3. Create Incident Report Record
    cursor = conn.cursor()
    
    rec_text = (
        "1. Confirm source IP block rule is active on boundary gateway.\n"
        "2. Review host authentication configuration logs for anomalies.\n"
        "3. Enforce immediate credential reset for user."
    )
    
    # Set default PDF path
    pdf_filename = f"reports/incident_report_{alert_id}.pdf"
    
    cursor.execute('''
        INSERT INTO incident_reports (alert_id, pdf_path, recommendations, generated_at)
        VALUES (?, ?, ?, ?)
    ''', (alert_id, pdf_filename, rec_text, datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
    report_id = cursor.lastrowid
    
    if close_conn:
        conn.commit()
        conn.close()
        
    return {
        "report_id": report_id,
        "actions_executed": actions_taken
    }
