import os
import sqlite3
import joblib
from datetime import datetime
from config import Config

_phishing_vectorizer = None
_phishing_model = None

def load_phishing_model():
    global _phishing_vectorizer, _phishing_model
    vec_path = os.path.join(Config.MODELS_DIR, 'phishing_vectorizer.joblib')
    model_path = os.path.join(Config.MODELS_DIR, 'phishing_model.joblib')
    
    if os.path.exists(vec_path):
        _phishing_vectorizer = joblib.load(vec_path)
    if os.path.exists(model_path):
        _phishing_model = joblib.load(model_path)

def analyze_email_phishing(email_text):
    global _phishing_vectorizer, _phishing_model
    if _phishing_model is None or _phishing_vectorizer is None:
        load_phishing_model()
        
    classification = "Safe"
    confidence = 100.0
    reasoning = "Email text appears to be typical, safe business correspondence."
    
    if _phishing_model is not None and _phishing_vectorizer is not None:
        # Preprocessing & Inference
        vector = _phishing_vectorizer.transform([email_text])
        pred = _phishing_model.predict(vector)[0]
        prob = _phishing_model.predict_proba(vector)[0]
        
        # Mapping classes
        classes = _phishing_model.classes_
        class_idx = list(classes).index(pred)
        confidence = round(prob[class_idx] * 100, 2)
        
        if pred == "phishing":
            classification = "Phishing"
            reasoning = "AI Classifier flagged this message as highly characteristic of phishing templates due to high occurrence of urgency words, threat cues, or link baiting terms."
            if confidence < 75.0:
                classification = "Suspicious"
                reasoning = "AI Classifier detected several suspicious patterns typical of credential harvesting but with marginal confidence."
        else:
            classification = "Safe"
            if max(prob) < 0.65:
                classification = "Suspicious"
                reasoning = "Unclear intent. The structure deviates from standard patterns but lacks explicit phishing signatures."
    else:
        # Simple rule-based checking fallback
        text_lower = email_text.lower()
        phish_signals = ["urgent", "verify", "account", "login", "password", "bank", "free", "gift card", "click here", "overdue", "invoice", "unauthorized", "update", "delivery", "suspended"]
        suspicious_signals = ["offer", "bonus", "confirm", "shared doc", "link", "attachment", "attention", "dear customer"]
        
        phish_hits = sum(1 for signal in phish_signals if signal in text_lower)
        suspicious_hits = sum(1 for signal in suspicious_signals if signal in text_lower)
        
        if phish_hits >= 3:
            classification = "Phishing"
            confidence = 80.0 + (phish_hits * 2.0)
            reasoning = f"Rule-Based check detected multiple high-risk phishing keywords: {', '.join([s for s in phish_signals if s in text_lower])}."
        elif phish_hits >= 1 or suspicious_hits >= 2:
            classification = "Suspicious"
            confidence = 65.0 + (phish_hits * 5.0) + (suspicious_hits * 2.0)
            reasoning = "Rule-Based check identified a few security-sensitive keywords suggesting account actions or link clicks."
        else:
            classification = "Safe"
            confidence = 95.0
            reasoning = "No classic phishing or urgent threat signatures were identified in the text contents."
            
        confidence = min(100.0, confidence)
        
    # Write to database
    try:
        conn = Config.get_db_connection()
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO phishing_results (email_text, classification, confidence, created_at)
            VALUES (?, ?, ?, ?)
        ''', (email_text, classification, confidence, datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Error saving phishing results: {e}")
        
    return {
        "classification": classification,
        "confidence": confidence,
        "reasoning": reasoning
    }

# Initial load attempts
try:
    load_phishing_model()
except Exception:
    pass
