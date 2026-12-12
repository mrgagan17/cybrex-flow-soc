import os
import sqlite3
import joblib
import pandas as pd
from datetime import datetime
from config import Config

_anomaly_model = None

def load_anomaly_model():
    global _anomaly_model
    model_path = os.path.join(Config.MODELS_DIR, 'behavior_anomaly_model.joblib')
    if os.path.exists(model_path):
        _anomaly_model = joblib.load(model_path)

def detect_user_anomaly(user_id, login_hour=None, duration_minutes=0.0, pages_visited=1, data_transfer_kb=10.0, failed_logins=0):
    global _anomaly_model
    if _anomaly_model is None:
        load_anomaly_model()
        
    if login_hour is None:
        login_hour = datetime.now().hour
        
    features = [login_hour, float(duration_minutes), int(pages_visited), float(data_transfer_kb), int(failed_logins)]
    
    anomaly_status = "Normal"
    anomaly_score = 0.0 # scale 0 to 100
    
    if _anomaly_model is not None:
        df_feats = pd.DataFrame([features], columns=[
            'login_hour', 'duration_minutes', 'pages_visited', 'data_transfer_kb', 'failed_logins'
        ])
        # predict returns 1 for inliers, -1 for outliers
        pred = _anomaly_model.predict(df_feats)[0]
        # decision function returns values where lower means more anomalous
        dec_func = _anomaly_model.decision_function(df_feats)[0]
        
        # map decision function to 0-100 anomaly score
        # dec_func usually ranges between -0.5 and +0.5. Outliers are < 0.
        anomaly_score = round(max(0, min(100, (0.5 - dec_func) * 100)), 2)
        
        if pred == -1:
            anomaly_status = "Anomaly"
            if anomaly_score > 75.0:
                anomaly_status = "Critical"
    else:
        # Fallback rule-based detection
        anomaly_status = "Normal"
        reasons = []
        
        # Rule 1: Abnormal hour
        if login_hour < 6 or login_hour > 22:
            anomaly_score += 30.0
            reasons.append("Off-hours access")
            
        # Rule 2: Excessive failed logins
        if failed_logins >= 3:
            anomaly_score += 40.0
            reasons.append("Multiple failed attempts")
            
        # Rule 3: Data transfer spike
        if data_transfer_kb > 500000.0:  # > 500 MB
            anomaly_score += 25.0
            reasons.append("High volume transfer")
            
        # Rule 4: excessive navigation
        if pages_visited > 150:
            anomaly_score += 20.0
            reasons.append("High page visit count")
            
        anomaly_score = min(100.0, anomaly_score)
        
        if anomaly_score >= 75.0:
            anomaly_status = "Critical"
        elif anomaly_score >= 40.0:
            anomaly_status = "Anomaly"
            
    # Save result to database
    try:
        conn = Config.get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO anomaly_results (user_id, score, risk_level, created_at)
            VALUES (?, ?, ?, ?)
        ''', (user_id, anomaly_score, anomaly_status, datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Error saving anomaly result: {e}")
        
    return {
        "anomaly_score": anomaly_score,
        "risk_level": anomaly_status,
        "features_checked": {
            "login_hour": login_hour,
            "session_duration_min": duration_minutes,
            "pages_visited": pages_visited,
            "data_transfer_kb": data_transfer_kb,
            "failed_logins": failed_logins
        }
    }

# Initial load attempts
try:
    load_anomaly_model()
except Exception:
    pass
