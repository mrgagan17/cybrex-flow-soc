import os
import re
import sqlite3
import joblib
import pandas as pd
from datetime import datetime, timedelta
from config import Config

# Global placeholders for loaded models
_rf_model = None
_lr_model = None

def load_models():
    global _rf_model, _lr_model
    rf_path = os.path.join(Config.MODELS_DIR, 'web_rf_model.joblib')
    lr_path = os.path.join(Config.MODELS_DIR, 'web_lr_model.joblib')
    
    if os.path.exists(rf_path):
        _rf_model = joblib.load(rf_path)
    if os.path.exists(lr_path):
        _lr_model = joblib.load(lr_path)

def get_recent_request_count(source_ip):
    """Retrieves request frequency from database for request rate feature."""
    try:
        conn = Config.get_db_connection()
        cursor = conn.cursor()
        # count requests in the last 1 minute from this IP
        one_min_ago = (datetime.now() - timedelta(minutes=1)).strftime('%Y-%m-%d %H:%M:%S')
        cursor.execute("SELECT COUNT(*) FROM log_entries WHERE source_ip = ? AND timestamp >= ?", (source_ip, one_min_ago))
        count = cursor.fetchone()[0]
        conn.close()
        return float(count)
    except Exception:
        return 1.0

def extract_features_from_log(raw_content, log_type, source_ip):
    """
    Extracts numerical features matching the training dataset from raw log text.
    Features:
    0. request_method (0=GET, 1=POST, 2=other)
    1. request_size (bytes)
    2. response_code (200, 301, 400, 401, 404, 500)
    3. payload_depth (length of query parameters/nested fields)
    4. has_sql_chars (count of SQL injection markers)
    5. has_xss_chars (count of XSS markers)
    6. request_rate (requests per minute from source IP)
    """
    content = raw_content.lower()
    
    # Method
    request_method = 0 # default GET
    if 'post' in content:
        request_method = 1
    elif any(x in content for x in ['put', 'delete', 'options']):
        request_method = 2
        
    # Size
    request_size = len(raw_content)
    
    # Response code
    response_code = 200
    code_match = re.search(r'\b(200|301|302|400|401|403|404|500|503)\b', content)
    if code_match:
        response_code = int(code_match.group(1))
    elif 'failed' in content or 'unauthorized' in content:
        response_code = 401
    elif 'error' in content or 'exception' in content:
        response_code = 500
        
    # Payload Depth
    # length of query string parameters or characters in URL params
    query_match = re.search(r'\?(.*)$', content)
    payload_depth = 0
    if query_match:
        payload_depth = len(query_match.group(1))
        
    # SQL markers
    sql_patterns = [
        r'\bselect\b', r'\bunion\b', r'\binsert\b', r'\bupdate\b', r'\bdelete\b', r'\'', r'--', r'/\*', r'\bor\b\s+\d+=\d+'
    ]
    has_sql_chars = sum(len(re.findall(pat, content)) for pat in sql_patterns)
    
    # XSS markers
    xss_patterns = [
        r'<script>', r'<\/script>', r'onerror', r'onload', r'javascript:', r'alert\(', r'<svg', r'confirm\(', r'prompt\('
    ]
    has_xss_chars = sum(len(re.findall(pat, content)) for pat in xss_patterns)
    
    # Request Rate
    request_rate = get_recent_request_count(source_ip)
    
    return [request_method, request_size, response_code, payload_depth, has_sql_chars, has_xss_chars, request_rate]

def predict_web_attack(raw_content, log_type, source_ip):
    global _rf_model, _lr_model
    if _rf_model is None or _lr_model is None:
        load_models()
        
    if _rf_model is None or _lr_model is None:
        # Fallback if models are not trained yet
        # Uses simple rules to return prediction details
        features = extract_features_from_log(raw_content, log_type, source_ip)
        has_sql = features[4]
        has_xss = features[5]
        rate = features[6]
        
        prob = 0.05
        if has_sql > 0 or has_xss > 0:
            prob = 0.85
        if rate > 100:
            prob = 0.90
            
        risk = "Low"
        if prob > 0.80:
            risk = "High"
        elif prob > 0.50:
            risk = "Medium"
            
        return {
            "probability": prob * 100,
            "risk_score": prob * 100,
            "risk_category": risk,
            "recommended_action": "Enable WAF blocking" if risk == "High" else "Monitor activity",
            "model_used": "Rule-Based Fallback Engine"
        }
        
    # Extract features
    feats = extract_features_from_log(raw_content, log_type, source_ip)
    df_feats = pd.DataFrame([feats], columns=[
        'request_method', 'request_size', 'response_code', 
        'payload_depth', 'has_sql_chars', 'has_xss_chars', 'request_rate'
    ])
    
    # Inference
    prob_rf = _rf_model.predict_proba(df_feats)[0][1]
    prob_lr = _lr_model.predict_proba(df_feats)[0][1]
    
    # Ensemble Average
    avg_prob = (prob_rf + prob_lr) / 2.0
    
    risk_category = "Low"
    if avg_prob >= 0.85:
        risk_category = "Critical"
    elif avg_prob >= 0.70:
        risk_category = "High"
    elif avg_prob >= 0.40:
        risk_category = "Medium"
        
    recommended_action = "No action required"
    if risk_category == "Critical":
        recommended_action = "Immediate automated IP ban and account lockout."
    elif risk_category == "High":
        recommended_action = "Add IP to temporary blocklist and trigger email notification."
    elif risk_category == "Medium":
        recommended_action = "Flag session for manual investigation and increase audit level."
        
    return {
        "probability": round(avg_prob * 100, 2),
        "risk_score": round(avg_prob * 100, 2),
        "risk_category": risk_category,
        "recommended_action": recommended_action,
        "model_used": "Random Forest + Logistic Regression Ensemble"
    }

# Initial load attempts
try:
    load_models()
except Exception:
    pass
