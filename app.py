import os
import pymysql
import random
import time
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_file, session
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect

from config import Config
from modules.auth import (
    get_user_by_id, get_user_by_username, register_user, 
    verify_and_login_user, change_user_password, lock_account,
    verify_user_password
)
from modules.log_ingestion import process_file_upload
from modules.threat_detection import analyze_single_log
from modules.malware_checker import calculate_sha256_stream, check_file_reputation
from modules.phishing_detector import analyze_email_phishing
from modules.prevention_engine import block_ip_address, unblock_ip_address, lock_compromised_user_account
from modules.chatbot import ask_security_chatbot
from modules.pdf_generator import create_incident_report_pdf
from modules.automation import start_background_jobs, stop_background_jobs
from modules.email_sender import send_email, test_smtp_connection

# Initialize Flask App
app = Flask(__name__)
app.config.from_object(Config)

# Enable CSRF Protection globally
csrf = CSRFProtect(app)

# Session Security Headers
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    # SESSION_COOKIE_SECURE=True  # Disabled for local HTTP development/demonstration
)

# Initialize Login Manager
login_manager = LoginManager()
login_manager.login_view = 'login_route'
login_manager.login_message_category = 'warning'
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return get_user_by_id(user_id)

def get_db_connection():
    return Config.get_db_connection()

# Helper to verify database presence
def ensure_database():
    if not os.path.exists(Config.DATABASE_PATH):
        print("Database not found. Executing build schema and seeding...")
        from init_db import build_schema, seed_data
        build_schema()
        seed_data()

# ----------------- Authentication Routes -----------------

@app.route('/login', methods=['GET', 'POST'])
def login_route():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard_route'))
        
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        source_ip = request.remote_addr
        
        user, msg = verify_and_login_user(username, password, source_ip)
        if user:
            login_user(user)
            flash("Welcome to the SOC Workspace. Session authenticated.", "success")
            return redirect(url_for('dashboard_route'))
        else:
            flash(msg, "danger")
            
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register_route():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        role = request.form.get('role')
        
        success, msg = register_user(username, email, password, role)
        if success:
            flash("Account successfully created. Please log in.", "success")
            return redirect(url_for('login_route'))
        else:
            flash(msg, "danger")
            
    return render_template('register.html')

@app.route('/logout')
@login_required
def logout_route():
    # Audit log before logout
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO audit_logs (user_id, action) VALUES (?, 'User logged out.')", (current_user.id,))
        conn.commit()
        conn.close()
    except Exception:
        pass
        
    logout_user()
    flash("Session terminated successfully.", "success")
    return redirect(url_for('login_route'))

# ----------------- Dashboard Route -----------------

@app.route('/')
@app.route('/dashboard')
@login_required
def dashboard_route():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # 1. Compile Severity statistics
    cursor.execute("SELECT COUNT(*) FROM threat_alerts WHERE severity = 'Critical'")
    crit_count = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM threat_alerts WHERE severity = 'High'")
    high_count = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM threat_alerts WHERE severity = 'Medium'")
    med_count = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM threat_alerts")
    total_alerts = cursor.fetchone()[0]
    
    stats = {
        "critical": crit_count,
        "high": high_count,
        "medium": med_count,
        "total_alerts": total_alerts
    }
    
    # 2. Fetch Active Threat Alerts for Queue
    cursor.execute('''
        SELECT ta.*, le.source_ip, le.username, le.log_type 
        FROM threat_alerts ta
        JOIN log_entries le ON ta.log_id = le.log_id
        WHERE ta.status = 'Active'
        ORDER BY ta.threat_score DESC, ta.alert_id DESC LIMIT 8
    ''')
    active_alerts = [dict(row) for row in cursor.fetchall()]
    
    # 3. Fetch Blocked IPs
    cursor.execute("SELECT * FROM blocked_ips ORDER BY block_id DESC LIMIT 10")
    blocked_ips = [dict(row) for row in cursor.fetchall()]
    
    # 4. Fetch Recent Login Logs
    cursor.execute('''
        SELECT timestamp, username, source_ip, raw_content 
        FROM log_entries 
        WHERE log_type = 'Employee Login' OR log_type = 'Authentication'
        ORDER BY log_id DESC LIMIT 10
    ''')
    recent_logins = [dict(row) for row in cursor.fetchall()]
    
    # 5. Compile line chart data (Alerts grouped by date for last 7 days)
    chart_labels = []
    chart_data = []
    for i in range(6, -1, -1):
        day = (datetime.now() - timedelta(days=i)).strftime('%Y-%m-%d')
        cursor.execute('''
            SELECT COUNT(ta.alert_id) 
            FROM threat_alerts ta
            JOIN log_entries le ON ta.log_id = le.log_id
            WHERE le.timestamp LIKE ?
        ''', (f"{day}%",))
        count = cursor.fetchone()[0]
        # Short label (e.g. Jun 22)
        label = (datetime.now() - timedelta(days=i)).strftime('%b %d')
        chart_labels.append(label)
        chart_data.append(count)
        
    # 6. Gather coordinates simulation marker list
    cursor.execute('''
        SELECT DISTINCT le.source_ip, le.log_type, ta.severity
        FROM threat_alerts ta
        JOIN log_entries le ON ta.log_id = le.log_id
        LIMIT 20
    ''')
    markers = [{"ip": row['source_ip'], "type": row['log_type'], "severity": row['severity']} for row in cursor.fetchall()]
    
    conn.close()
    
    return render_template(
        'dashboard.html', 
        stats=stats, 
        active_alerts=active_alerts, 
        blocked_ips=blocked_ips,
        recent_logins=recent_logins,
        chart_labels=chart_labels,
        chart_data=chart_data,
        map_markers=markers
    )

# ----------------- Log Ingestion & Analyzers -----------------

@app.route('/upload', methods=['GET', 'POST'])
@login_required
def upload_logs_route():
    scan_result = None
    phishing_result = None
    
    if request.method == 'POST':
        upload_type = request.form.get('upload_type')
        
        # RBAC Check
        if current_user.role == 'Viewer':
            flash("Permission Denied: Viewer accounts are read-only.", "danger")
            return redirect(url_for('upload_logs_route'))
            
        if upload_type == 'logs':
            log_source = request.form.get('log_source')
            file = request.files.get('log_file')
            if file and file.filename != '':
                ext = file.filename.rsplit('.', 1)[1].lower() if '.' in file.filename else ''
                if ext in Config.ALLOWED_EXTENSIONS:
                    # Save locally
                    filepath = os.path.join(Config.UPLOAD_FOLDER, file.filename)
                    file.save(filepath)
                    
                    try:
                        # Ingest and normalize
                        count = process_file_upload(filepath, ext)
                        flash(f"Successfully processed {count} log entries from {file.filename}.", "success")
                    except Exception as e:
                        flash(f"Error parsing log file: {str(e)}", "danger")
                else:
                    flash("Invalid file extension. Please upload CSV, JSON, or TXT formats.", "danger")
                    
        elif upload_type == 'malware':
            file = request.files.get('malware_file')
            if file and file.filename != '':
                # Read stream and check signature
                try:
                    file_hash = calculate_sha256_stream(file)
                    scan_result = check_file_reputation(file_hash, file.filename)
                    scan_result['filename'] = file.filename
                    
                    # Log scan audit
                    conn = get_db_connection()
                    cursor = conn.cursor()
                    cursor.execute("INSERT INTO audit_logs (user_id, action) VALUES (?, ?)",
                                   (current_user.id, f"Executed malware hash scan for '{file.filename}'. Result: {scan_result['status']}"))
                    conn.commit()
                    conn.close()
                except Exception as e:
                    flash(f"Error checking file reputation: {str(e)}", "danger")
                    
        elif upload_type == 'phishing':
            email_text = request.form.get('email_text')
            if email_text:
                phishing_result = analyze_email_phishing(email_text)
                
                # Log phishing audit
                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute("INSERT INTO audit_logs (user_id, action) VALUES (?, ?)",
                               (current_user.id, f"Executed phishing classification check. Verdict: {phishing_result['classification']}"))
                conn.commit()
                conn.close()
                
    return render_template('upload_logs.html', scan_result=scan_result, phishing_result=phishing_result)

# ----------------- Threat Alerts Router -----------------

@app.route('/alerts')
@login_required
def alerts_route():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Query all active or resolved alerts
    cursor.execute('''
        SELECT ta.*, le.source_ip, le.destination_ip, le.username, le.log_type, le.raw_content, le.timestamp
        FROM threat_alerts ta
        JOIN log_entries le ON ta.log_id = le.log_id
        ORDER BY ta.threat_score DESC, ta.alert_id DESC
    ''')
    alerts = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return render_template('alerts.html', alerts=alerts)

# ----------------- Incidents Reports Router -----------------

@app.route('/incidents')
@login_required
def incidents_route():
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Query incidents joins threat_alerts & log_entries
    cursor.execute('''
        SELECT ir.*, ta.severity, le.source_ip, le.username
        FROM incident_reports ir
        JOIN threat_alerts ta ON ir.alert_id = ta.alert_id
        JOIN log_entries le ON ta.log_id = le.log_id
        ORDER BY ir.report_id DESC
    ''')
    incidents = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return render_template('incidents.html', incidents=incidents)

# ----------------- Threat Intel Registry Router -----------------

@app.route('/threat_intel')
@login_required
def threat_intel_route():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM threat_intelligence ORDER BY indicator_id DESC")
    indicators = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return render_template('threat_intel.html', indicators=indicators)

@app.route('/threat_intel/add', methods=['POST'])
@login_required
def threat_intel_add():
    if current_user.role == 'Viewer':
        flash("Permission Denied: Viewer accounts are read-only.", "danger")
        return redirect(url_for('threat_intel_route'))
        
    itype = request.form.get('indicator_type')
    ivalue = request.form.get('indicator_value').strip()
    sev = request.form.get('severity')
    
    if ivalue:
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO threat_intelligence (indicator_type, indicator_value, severity)
                VALUES (?, ?, ?)
            ''', (itype, ivalue, sev))
            
            cursor.execute("INSERT INTO audit_logs (user_id, action) VALUES (?, ?)",
                           (current_user.id, f"Added IOC: {itype} -> {ivalue} (Severity: {sev})"))
            
            conn.commit()
            conn.close()
            flash(f"Successfully registered IOC indicator '{ivalue}' in threat registry.", "success")
        except pymysql.err.IntegrityError:
            flash(f"Indicator value '{ivalue}' is already registered.", "danger")
        except Exception as e:
            flash(f"Error adding indicator: {str(e)}", "danger")
            
    return redirect(url_for('threat_intel_route'))

@app.route('/threat_intel/delete/<int:indicator_id>', methods=['POST'])
@login_required
def threat_intel_delete(indicator_id):
    if current_user.role == 'Viewer':
        flash("Permission Denied: Viewer accounts are read-only.", "danger")
        return redirect(url_for('threat_intel_route'))
        
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Query indicator details for auditing
    cursor.execute("SELECT indicator_type, indicator_value FROM threat_intelligence WHERE indicator_id = ?", (indicator_id,))
    row = cursor.fetchone()
    
    if row:
        cursor.execute("DELETE FROM threat_intelligence WHERE indicator_id = ?", (indicator_id,))
        cursor.execute("INSERT INTO audit_logs (user_id, action) VALUES (?, ?)",
                       (current_user.id, f"Deleted IOC: {row['indicator_type']} -> {row['indicator_value']}"))
        conn.commit()
        flash("Threat indicator successfully removed from registry.", "success")
    else:
        flash("Indicator not found.", "danger")
        
    conn.close()
    return redirect(url_for('threat_intel_route'))

# ----------------- Chatbot Route -----------------

@app.route('/chatbot')
@login_required
def chatbot_route():
    return render_template('chatbot.html')

@app.route('/chatbot/query', methods=['POST'])
@login_required
def chatbot_query():
    data = request.get_json() or {}
    message = data.get('message', '').strip()
    
    if not message:
        return jsonify({"response": "I didn't receive a message. How can I help secure your network?"})
        
    response_text = ask_security_chatbot(message)
    return jsonify({"response": response_text})

# ----------------- SOAR Direct Actions -----------------

@app.route('/action/block_ip', methods=['POST'])
@login_required
def action_block_ip():
    if current_user.role == 'Viewer':
        flash("Permission Denied: Viewer accounts are read-only.", "danger")
        return redirect(url_for('alerts_route'))
        
    ip = request.form.get('ip_address')
    if ip:
        success, msg = block_ip_address(ip, reason=f"Manual SOC analyst drop triggered by {current_user.username}")
        if success:
            flash(f"IP Banned. {msg}", "success")
        else:
            flash(f"Error blocking IP: {msg}", "danger")
            
    return redirect(url_for('alerts_route'))

@app.route('/action/lock_user', methods=['POST'])
@login_required
def action_lock_user():
    if current_user.role == 'Viewer':
        flash("Permission Denied: Viewer accounts are read-only.", "danger")
        return redirect(url_for('alerts_route'))
        
    username = request.form.get('username')
    if username:
        success, msg = lock_compromised_user_account(username, reason=f"Manual SOC analyst lock triggered by {current_user.username}")
        if success:
            flash(f"Account locked successfully. {msg}", "success")
        else:
            flash(f"Error locking account: {msg}", "danger")
            
    return redirect(url_for('alerts_route'))

@app.route('/action/resolve_alert', methods=['POST'])
@login_required
def action_resolve_alert():
    if current_user.role == 'Viewer':
        flash("Permission Denied: Viewer accounts are read-only.", "danger")
        return redirect(url_for('alerts_route'))
        
    alert_id = request.form.get('alert_id')
    if alert_id:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE threat_alerts SET status = 'Resolved' WHERE alert_id = ?", (alert_id,))
        cursor.execute("INSERT INTO audit_logs (user_id, action) VALUES (?, ?)",
                       (current_user.id, f"Resolved Alert ID {alert_id}"))
        conn.commit()
        conn.close()
        flash(f"Threat alert ID #{alert_id} marked resolved.", "success")
        
    return redirect(url_for('alerts_route'))

# ----------------- Technical Reports Router -----------------

@app.route('/download_report/<int:alert_id>')
@login_required
def download_report(alert_id):
    pdf_path = os.path.join(Config.REPORTS_FOLDER, f"incident_report_{alert_id}.pdf")
    
    # Check if report already exists, compile it if missing
    if not os.path.exists(pdf_path):
        try:
            create_incident_report_pdf(alert_id)
        except Exception as e:
            flash(f"Could not compile PDF report on-the-fly: {str(e)}", "danger")
            return redirect(url_for('incidents_route'))
            
    return send_file(pdf_path, as_attachment=True, download_name=f"incident_report_{alert_id}.pdf")

# ----------------- User Profile / Change Password -----------------

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile_route():
    if request.method == 'POST':
        old_pwd = request.form.get('old_password')
        new_pwd = request.form.get('new_password')
        conf_pwd = request.form.get('confirm_password')
        
        if not old_pwd or not new_pwd or not conf_pwd:
            flash("Please fill in all password fields.", "danger")
            return redirect(url_for('profile_route'))
            
        if new_pwd != conf_pwd:
            flash("New passwords do not match.", "danger")
            return redirect(url_for('profile_route'))
            
        success, msg = change_user_password(current_user.id, old_pwd, new_pwd)
        if success:
            flash("Password updated successfully.", "success")
        else:
            flash(msg, "danger")
        return redirect(url_for('profile_route'))
            
    return render_template('profile.html')

# ----------------- Forgot Password Routes -----------------

@app.route('/forgot-password', methods=['GET'])
def forgot_password_route():
    return render_template('forgot_password.html')

@app.route('/forgot-password/request_otp', methods=['POST'])
def forgot_password_request_otp():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    email = data.get('email', '').strip()
    
    if not username or not email:
        return jsonify({"success": False, "msg": "Please fill in all fields."})
        
    # Check database to see if username and email match
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT user_id, email FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()
    
    if not row or row['email'].lower() != email.lower():
        return jsonify({"success": False, "msg": "No account found matching this username and email combination."})
        
    # Generate 6-digit OTP
    otp = f"{random.randint(100000, 999999)}"
    
    # Store in session
    session['forgot_pwd_username'] = username
    session['forgot_pwd_email'] = email
    session['forgot_pwd_otp'] = otp
    session['forgot_pwd_otp_expiry'] = time.time() + 300
    session['forgot_pwd_verified'] = False
    
    # Send email
    body_html = f"Hello {username},<br/><br/>You requested a password reset. Your verification OTP is: <strong>{otp}</strong>. It is valid for 5 minutes."
    sent, email_msg = send_email(email, "Password Reset Verification OTP", body_html)
    
    if sent:
        return jsonify({
            "success": True, 
            "msg": f"Verification OTP has been sent to your email address: {email}."
        })
    else:
        return jsonify({
            "success": False,
            "msg": email_msg
        })

@app.route('/forgot-password/verify_otp', methods=['POST'])
def forgot_password_verify_otp():
    data = request.get_json() or {}
    otp_code = data.get('otp_code', '').strip()
    
    if not otp_code:
        return jsonify({"success": False, "msg": "Please enter the OTP."})
        
    session_otp = session.get('forgot_pwd_otp')
    session_expiry = session.get('forgot_pwd_otp_expiry')
    
    if not session_otp or not session_expiry:
        return jsonify({"success": False, "msg": "Please request an OTP first."})
        
    if time.time() > session_expiry:
        # Clear forgot password session keys
        session.pop('forgot_pwd_otp', None)
        session.pop('forgot_pwd_otp_expiry', None)
        return jsonify({"success": False, "msg": "The OTP has expired. Please request a new one."})
        
    if otp_code != session_otp:
        return jsonify({"success": False, "msg": "Invalid OTP. Please try again."})
        
    # OTP verified!
    session['forgot_pwd_verified'] = True
    # Clean up OTP keys from session to prevent reuse
    session.pop('forgot_pwd_otp', None)
    session.pop('forgot_pwd_otp_expiry', None)
    
    return jsonify({"success": True})

@app.route('/forgot-password/reset', methods=['GET', 'POST'])
def reset_password_route():
    # Must be verified first
    if not session.get('forgot_pwd_verified'):
        flash("Please verify your identity using OTP first.", "danger")
        return redirect(url_for('forgot_password_route'))
        
    if request.method == 'POST':
        new_pwd = request.form.get('new_password')
        conf_pwd = request.form.get('confirm_password')
        username = session.get('forgot_pwd_username')
        
        if not new_pwd or not conf_pwd:
            flash("Please fill in all password fields.", "danger")
            return render_template('reset_password.html')
            
        if new_pwd != conf_pwd:
            flash("New passwords do not match.", "danger")
            return render_template('reset_password.html')
            
        # Update user in DB
        import bcrypt
        new_hash = bcrypt.hashpw(new_pwd.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Check user id for audit logging
        cursor.execute("SELECT user_id FROM users WHERE username = ?", (username,))
        u_row = cursor.fetchone()
        
        if u_row:
            user_id = u_row['user_id']
            cursor.execute("UPDATE users SET password_hash = ?, failed_attempts = 0, account_locked = 0 WHERE user_id = ?", (new_hash, user_id))
            cursor.execute("INSERT INTO audit_logs (user_id, action) VALUES (?, ?)", 
                           (user_id, "User successfully reset their password via Forgot Password self-recovery."))
            conn.commit()
            
        conn.close()
        
        # Clear forgot password session keys
        session.pop('forgot_pwd_username', None)
        session.pop('forgot_pwd_email', None)
        session.pop('forgot_pwd_verified', None)
        
        flash("Password successfully reset. Please log in with your new credentials.", "success")
        return redirect(url_for('login_route'))
        
    return render_template('reset_password.html')

# ----------------- Main Launcher -----------------

if __name__ == '__main__':
    # Initialize directory trees & seed databases
    ensure_database()
    
    # Start the automated polling background thread
    # Poll database for new unprocessed logs every 5 seconds
    start_background_jobs(interval=5)
    
    try:
        app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False) # Reload disabled to prevent double background scheduling loops
    finally:
        # Stop background thread on termination
        stop_background_jobs()
