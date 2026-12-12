import sqlite3
import bcrypt
from datetime import datetime
from flask_login import UserMixin
from config import Config

class User(UserMixin):
    def __init__(self, user_id, username, email, role, failed_attempts, account_locked, created_at):
        self.id = user_id
        self.username = username
        self.email = email
        self.role = role
        self.failed_attempts = failed_attempts
        self.account_locked = account_locked
        self.created_at = created_at

    @property
    def is_active(self):
        return self.account_locked == 0

    def has_role(self, role_name):
        # Admin can do anything
        if self.role == 'Admin':
            return True
        if role_name == 'Security Analyst' and self.role == 'Security Analyst':
            return True
        if role_name == 'Viewer':
            return True # everyone can view
        return False

def get_db_connection():
    return Config.get_db_connection()

def get_user_by_id(user_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE user_id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return User(
            user_id=row['user_id'],
            username=row['username'],
            email=row['email'],
            role=row['role'],
            failed_attempts=row['failed_attempts'],
            account_locked=row['account_locked'],
            created_at=row['created_at']
        )
    return None

def get_user_by_username(username):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return User(
            user_id=row['user_id'],
            username=row['username'],
            email=row['email'],
            role=row['role'],
            failed_attempts=row['failed_attempts'],
            account_locked=row['account_locked'],
            created_at=row['created_at']
        )
    return None

def register_user(username, email, password, role):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Check if user already exists
    cursor.execute("SELECT user_id FROM users WHERE username = ?", (username,))
    if cursor.fetchone():
        conn.close()
        return False, "Username already exists"
        
    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    try:
        cursor.execute('''
            INSERT INTO users (username, email, password_hash, role)
            VALUES (?, ?, ?, ?)
        ''', (username, email, hashed, role))
        user_id = cursor.lastrowid
        
        # Log Audit
        cursor.execute('''
            INSERT INTO audit_logs (user_id, action)
            VALUES (?, ?)
        ''', (user_id, f"Registered new user account: {username} with role {role}"))
        
        conn.commit()
        conn.close()
        return True, "User successfully registered"
    except Exception as e:
        conn.close()
        return False, f"Error registering user: {str(e)}"

def verify_and_login_user(username, password, source_ip=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    
    if not row:
        conn.close()
        return None, "Invalid username or password"
        
    user_id = row['user_id']
    stored_hash = row['password_hash']
    failed_attempts = row['failed_attempts']
    account_locked = row['account_locked']
    
    # Check if locked
    if account_locked == 1:
        conn.close()
        return None, "Account is locked due to multiple failed login attempts. Contact an Administrator."
        
    # Check password
    if bcrypt.checkpw(password.encode('utf-8'), stored_hash.encode('utf-8')):
        # Reset failed attempts
        cursor.execute("UPDATE users SET failed_attempts = 0 WHERE user_id = ?", (user_id,))
        
        # Log Audit
        cursor.execute('''
            INSERT INTO audit_logs (user_id, action)
            VALUES (?, ?)
        ''', (user_id, f"User logged in successfully from IP: {source_ip or 'Unknown'}"))
        
        conn.commit()
        
        user = User(
            user_id=row['user_id'],
            username=row['username'],
            email=row['email'],
            role=row['role'],
            failed_attempts=0,
            account_locked=0,
            created_at=row['created_at']
        )
        conn.close()
        return user, "Success"
    else:
        new_attempts = failed_attempts + 1
        lockout_triggered = False
        
        if new_attempts >= Config.MAX_LOGIN_ATTEMPTS:
            cursor.execute("UPDATE users SET failed_attempts = ?, account_locked = 1 WHERE user_id = ?", (new_attempts, user_id))
            lockout_triggered = True
            # Log Audit
            cursor.execute('''
                INSERT INTO audit_logs (user_id, action)
                VALUES (?, ?)
            ''', (user_id, f"Account locked due to {new_attempts} failed login attempts. Source IP: {source_ip or 'Unknown'}"))
        else:
            cursor.execute("UPDATE users SET failed_attempts = ? WHERE user_id = ?", (new_attempts, user_id))
            # Log Audit
            cursor.execute('''
                INSERT INTO audit_logs (user_id, action)
                VALUES (?, ?)
            ''', (user_id, f"Failed login attempt ({new_attempts}/{Config.MAX_LOGIN_ATTEMPTS}). Source IP: {source_ip or 'Unknown'}"))
            
        conn.commit()
        conn.close()
        
        if lockout_triggered:
            return None, f"Incorrect password. Account has been locked due to {Config.MAX_LOGIN_ATTEMPTS} failed attempts."
        else:
            return None, f"Invalid username or password. ({Config.MAX_LOGIN_ATTEMPTS - new_attempts} attempts remaining)"
def verify_user_password(user_id, password):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT password_hash FROM users WHERE user_id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return False
    return bcrypt.checkpw(password.encode('utf-8'), row['password_hash'].encode('utf-8'))

def change_user_password(user_id, old_password, new_password):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT password_hash FROM users WHERE user_id = ?", (user_id,))
    row = cursor.fetchone()
    
    if not row or not bcrypt.checkpw(old_password.encode('utf-8'), row['password_hash'].encode('utf-8')):
        conn.close()
        return False, "Incorrect current password"
        
    new_hash = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    cursor.execute("UPDATE users SET password_hash = ? WHERE user_id = ?", (new_hash, user_id))
    
    # Audit log
    cursor.execute('''
        INSERT INTO audit_logs (user_id, action)
        VALUES (?, ?)
    ''', (user_id, "User successfully changed their password."))
    
    conn.commit()
    conn.close()
    return True, "Password updated successfully"

def lock_account(username):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET account_locked = 1 WHERE username = ?", (username,))
    
    cursor.execute("SELECT user_id FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    if row:
        cursor.execute("INSERT INTO audit_logs (user_id, action) VALUES (?, ?)", 
                       (row['user_id'], "User account locked by SOAR prevention engine."))
    conn.commit()
    conn.close()

def unlock_account(user_id, admin_user_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET account_locked = 0, failed_attempts = 0 WHERE user_id = ?", (user_id,))
    
    cursor.execute("INSERT INTO audit_logs (user_id, action) VALUES (?, ?)", 
                   (admin_user_id, f"Admin unlocked account ID: {user_id}"))
    conn.commit()
    conn.close()
