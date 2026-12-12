import csv
import json
import re
import sqlite3
from datetime import datetime
from config import Config

def get_db_connection():
    return Config.get_db_connection()

def parse_txt_log_line(line):
    """
    Parses common log formats from TXT file.
    Examples:
    - 2026-06-22 10:30:15 [Auth] IP: 192.168.1.50 User: billing_admin - Message: Failed SSH login
    - [Web Server] 192.168.1.100 -> 10.0.0.5 - [2026-06-22 11:22:33] - GET /api/data - 200 OK
    """
    line = line.strip()
    if not line:
        return None

    # Default values
    source_ip = "0.0.0.0"
    destination_ip = "127.0.0.1"
    username = "unknown"
    log_type = "Application"
    raw_content = line
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    # Try matching datetime
    dt_match = re.search(r'(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})', line)
    if dt_match:
        timestamp = dt_match.group(1)
        if timestamp.startswith('2026-06-22'):
            timestamp = timestamp.replace('2026-06-22', datetime.now().strftime('%Y-%m-%d'))

    # Try matching IPs
    ips = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', line)
    if len(ips) >= 1:
        source_ip = ips[0]
    if len(ips) >= 2:
        destination_ip = ips[1]

    # Try matching log type in brackets e.g. [Auth], [Web Server]
    type_match = re.search(r'\[([a-zA-Z\s_]+)\]', line)
    if type_match:
        candidate_type = type_match.group(1).strip()
        # Map to known types
        valid_types = ['Employee Login', 'Authentication', 'Email', 'Web Server', 'Application']
        for vt in valid_types:
            if candidate_type.lower() in vt.lower() or vt.lower() in candidate_type.lower():
                log_type = vt
                break

    # Try matching username
    user_match = re.search(r'(?i)(?:user|username|usr)[:=]\s*([a-zA-Z0-9_\-\.]+)', line)
    if user_match:
        username = user_match.group(1)
    else:
        # Check if there is an email address we can use as username
        email_match = re.search(r'([a-zA-Z0-9_\-\.]+@[a-zA-Z0-9_\-\.]+)', line)
        if email_match:
            username = email_match.group(1)

    return {
        'source_ip': source_ip,
        'destination_ip': destination_ip,
        'username': username,
        'log_type': log_type,
        'raw_content': raw_content,
        'timestamp': timestamp
    }

def ingest_csv_logs(filepath):
    conn = get_db_connection()
    cursor = conn.cursor()
    count = 0
    
    with open(filepath, mode='r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            source_ip = row.get('source_ip') or row.get('src_ip') or '0.0.0.0'
            destination_ip = row.get('destination_ip') or row.get('dst_ip') or '127.0.0.1'
            username = row.get('username') or row.get('user') or 'unknown'
            log_type = row.get('log_type') or row.get('type') or 'Application'
            raw_content = row.get('raw_content') or row.get('message') or str(dict(row))
            timestamp = row.get('timestamp') or row.get('time') or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            if timestamp.startswith('2026-06-22'):
                timestamp = timestamp.replace('2026-06-22', datetime.now().strftime('%Y-%m-%d'))
            
            cursor.execute('''
                INSERT INTO log_entries (source_ip, destination_ip, username, log_type, raw_content, timestamp, processed)
                VALUES (?, ?, ?, ?, ?, ?, 0)
            ''', (source_ip, destination_ip, username, log_type, raw_content, timestamp))
            count += 1
            
    conn.commit()
    conn.close()
    return count

def ingest_json_logs(filepath):
    conn = get_db_connection()
    cursor = conn.cursor()
    count = 0
    
    with open(filepath, mode='r', encoding='utf-8') as f:
        data = json.load(f)
        # Handle if it is a single dict instead of a list
        if isinstance(data, dict):
            data = [data]
            
        for item in data:
            source_ip = item.get('source_ip') or item.get('src_ip') or '0.0.0.0'
            destination_ip = item.get('destination_ip') or item.get('dst_ip') or '127.0.0.1'
            username = item.get('username') or item.get('user') or 'unknown'
            log_type = item.get('log_type') or item.get('type') or 'Application'
            raw_content = item.get('raw_content') or item.get('message') or str(item)
            timestamp = item.get('timestamp') or item.get('time') or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            if timestamp.startswith('2026-06-22'):
                timestamp = timestamp.replace('2026-06-22', datetime.now().strftime('%Y-%m-%d'))
            
            cursor.execute('''
                INSERT INTO log_entries (source_ip, destination_ip, username, log_type, raw_content, timestamp, processed)
                VALUES (?, ?, ?, ?, ?, ?, 0)
            ''', (source_ip, destination_ip, username, log_type, raw_content, timestamp))
            count += 1
            
    conn.commit()
    conn.close()
    return count

def ingest_txt_logs(filepath):
    conn = get_db_connection()
    cursor = conn.cursor()
    count = 0
    
    with open(filepath, mode='r', encoding='utf-8') as f:
        for line in f:
            parsed = parse_txt_log_line(line)
            if parsed:
                cursor.execute('''
                    INSERT INTO log_entries (source_ip, destination_ip, username, log_type, raw_content, timestamp, processed)
                    VALUES (?, ?, ?, ?, ?, ?, 0)
                ''', (parsed['source_ip'], parsed['destination_ip'], parsed['username'], 
                      parsed['log_type'], parsed['raw_content'], parsed['timestamp']))
                count += 1
                
    conn.commit()
    conn.close()
    return count

def process_file_upload(filepath, file_extension):
    ext = file_extension.lower()
    if ext == 'csv':
        return ingest_csv_logs(filepath)
    elif ext == 'json':
        return ingest_json_logs(filepath)
    elif ext == 'txt':
        return ingest_txt_logs(filepath)
    else:
        raise ValueError(f"Unsupported file type: {ext}")
