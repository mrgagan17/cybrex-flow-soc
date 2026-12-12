import os
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
import joblib
from config import Config

def ensure_dirs():
    os.makedirs(Config.DATASETS_DIR, exist_ok=True)
    os.makedirs(Config.MODELS_DIR, exist_ok=True)

def train_phishing_model():
    print("Training Phishing Email Classifier...")
    # Synthetic email datasets
    emails = [
        # Phishing
        ("URGENT: Verify your bank account login credentials now!", "phishing"),
        ("You have won a free $1000 Amazon gift card! Click here.", "phishing"),
        ("Update your email password immediately to prevent deletion", "phishing"),
        ("Action Required: Direct deposit information updated", "phishing"),
        ("Suspicious login attempt on your account - Reset password", "phishing"),
        ("Invoice payment overdue - download attachment to review", "phishing"),
        ("Congratulations! You are selected for a work from home job", "phishing"),
        ("Account suspension notification - Click link to verify identity", "phishing"),
        ("Your package delivery is pending. Pay shipping fee of $1.50", "phishing"),
        ("Shared document: Financial audit reports 2026.docx", "phishing"),
        # Safe (Ham)
        ("Weekly project status update meeting notes", "safe"),
        ("Request for feedback on the new software design architecture", "safe"),
        ("Quarterly budget review and financial statements draft", "safe"),
        ("Can we schedule a short call to discuss marketing strategy?", "safe"),
        ("Your subscription invoice has been successfully processed", "safe"),
        ("Invitation: Happy Hour and team building event this Friday", "safe"),
        ("GitHub repository pull request merged by teammate", "safe"),
        ("Hey, here is the document you asked for yesterday", "safe"),
        ("SME security platform deployment roadmap discussion", "safe"),
        ("Lunch order group list for tomorrow's team workshop", "safe"),
    ]
    
    # Expand dataset with modifications to make it robust
    phishing_templates = [
        "URGENT: Click here to verify your {} account",
        "Your {} payment is overdue. View PDF invoice immediately",
        "Congratulations! You won the {} raffle. Claim prize here",
        "Suspicious login from {} detected. Reset your password",
        "Warning: your {} account is locked. Confirm details",
    ]
    safe_templates = [
        "Re: Discussion about the {} project roadmap",
        "Are you available for the {} meeting tomorrow?",
        "Completed editing the {} presentation draft",
        "Signed client contract for {} services",
        "Weekly status update report for {} operations",
    ]
    services = ["Netflix", "Amazon", "PayPal", "Office365", "Google", "Chase Bank", "Bank of America", "Zoom"]
    projects = ["Marketing", "HR onboarding", "Backend API", "Frontend Design", "CI/CD Pipeline", "SQL Database"]
    
    extra_emails = []
    for s in services:
        for t in phishing_templates:
            extra_emails.append((t.format(s), "phishing"))
    for p in projects:
        for t in safe_templates:
            extra_emails.append((t.format(p), "safe"))
            
    all_emails = emails + extra_emails
    df = pd.DataFrame(all_emails, columns=['text', 'label'])
    
    # Save dataset to CSV
    df.to_csv(os.path.join(Config.DATASETS_DIR, 'phishing_dataset.csv'), index=False)
    
    # Train
    vectorizer = TfidfVectorizer(stop_words='english', max_features=1000)
    X = vectorizer.fit_transform(df['text'])
    y = df['label']
    
    model = MultinomialNB()
    model.fit(X, y)
    
    # Save model artifacts
    joblib.dump(vectorizer, os.path.join(Config.MODELS_DIR, 'phishing_vectorizer.joblib'))
    joblib.dump(model, os.path.join(Config.MODELS_DIR, 'phishing_model.joblib'))
    print("Phishing classifier trained and saved.")

def train_web_attack_classifier():
    print("Training Web Attack Classifier (Random Forest & Logistic Regression)...")
    
    # Generate web access log statistics
    # Features:
    # 0. request_method (0=GET, 1=POST, 2=PUT/DELETE)
    # 1. request_size (bytes)
    # 2. response_code (200, 301, 400, 401, 404, 500)
    # 3. payload_depth (length of query parameters/nested fields)
    # 4. has_sql_chars (count of SQL injection markers: select, union, ', --, /*)
    # 5. has_xss_chars (count of XSS markers: <script>, img, onerror, javascript)
    # 6. request_rate (requests per minute from source IP)
    
    np.random.seed(42)
    n_samples = 1500
    
    # Generate normal logs (85%)
    n_normal = int(n_samples * 0.85)
    normal_data = {
        'request_method': np.random.choice([0, 1], size=n_normal, p=[0.75, 0.25]),
        'request_size': np.random.randint(100, 2000, size=n_normal),
        'response_code': np.random.choice([200, 301, 302, 404], size=n_normal, p=[0.85, 0.05, 0.05, 0.05]),
        'payload_depth': np.random.randint(0, 10, size=n_normal),
        'has_sql_chars': np.random.choice([0, 1], size=n_normal, p=[0.99, 0.01]),
        'has_xss_chars': np.random.choice([0, 1], size=n_normal, p=[0.995, 0.005]),
        'request_rate': np.random.exponential(scale=15.0, size=n_normal)
    }
    df_normal = pd.DataFrame(normal_data)
    df_normal['is_attack'] = 0
    
    # Generate attack logs (15%)
    n_attack = n_samples - n_normal
    attack_types = np.random.choice(['sqli', 'xss', 'bruteforce', 'dos'], size=n_attack, p=[0.3, 0.3, 0.2, 0.2])
    
    attack_data = {
        'request_method': [],
        'request_size': [],
        'response_code': [],
        'payload_depth': [],
        'has_sql_chars': [],
        'has_xss_chars': [],
        'request_rate': []
    }
    
    for att in attack_types:
        if att == 'sqli':
            attack_data['request_method'].append(np.random.choice([0, 1], p=[0.4, 0.6]))
            attack_data['request_size'].append(np.random.randint(400, 5000))
            attack_data['response_code'].append(np.random.choice([200, 500, 403], p=[0.4, 0.4, 0.2]))
            attack_data['payload_depth'].append(np.random.randint(15, 60))
            attack_data['has_sql_chars'].append(np.random.randint(2, 8))
            attack_data['has_xss_chars'].append(0)
            attack_data['request_rate'].append(np.random.uniform(5.0, 50.0))
        elif att == 'xss':
            attack_data['request_method'].append(np.random.choice([0, 1], p=[0.3, 0.7]))
            attack_data['request_size'].append(np.random.randint(500, 6000))
            attack_data['response_code'].append(np.random.choice([200, 400, 403], p=[0.5, 0.3, 0.2]))
            attack_data['payload_depth'].append(np.random.randint(20, 80))
            attack_data['has_sql_chars'].append(0)
            attack_data['has_xss_chars'].append(np.random.randint(2, 6))
            attack_data['request_rate'].append(np.random.uniform(5.0, 30.0))
        elif att == 'bruteforce':
            attack_data['request_method'].append(1) # POST login requests
            attack_data['request_size'].append(np.random.randint(100, 300))
            attack_data['response_code'].append(401) # Unauthorized
            attack_data['payload_depth'].append(np.random.randint(0, 3))
            attack_data['has_sql_chars'].append(0)
            attack_data['has_xss_chars'].append(0)
            attack_data['request_rate'].append(np.random.uniform(120, 600)) # very high rate
        elif att == 'dos':
            attack_data['request_method'].append(0)
            attack_data['request_size'].append(np.random.randint(50, 200))
            attack_data['response_code'].append(np.random.choice([200, 503], p=[0.8, 0.2]))
            attack_data['payload_depth'].append(0)
            attack_data['has_sql_chars'].append(0)
            attack_data['has_xss_chars'].append(0)
            attack_data['request_rate'].append(np.random.uniform(1000, 5000)) # extreme rate
            
    df_attack = pd.DataFrame(attack_data)
    df_attack['is_attack'] = 1
    
    df_all = pd.concat([df_normal, df_attack], ignore_index=True)
    df_all.to_csv(os.path.join(Config.DATASETS_DIR, 'web_access_dataset.csv'), index=False)
    
    # Train RandomForest & Logistic Regression
    X = df_all.drop(columns=['is_attack'])
    y = df_all['is_attack']
    
    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    rf.fit(X, y)
    
    lr = LogisticRegression(max_iter=1000, random_state=42)
    lr.fit(X, y)
    
    # Save model artifacts
    joblib.dump(rf, os.path.join(Config.MODELS_DIR, 'web_rf_model.joblib'))
    joblib.dump(lr, os.path.join(Config.MODELS_DIR, 'web_lr_model.joblib'))
    print("Web attack models (Random Forest, Logistic Regression) trained and saved.")

def train_behavior_anomaly_detector():
    print("Training Behavior Anomaly Detector (Isolation Forest)...")
    
    # Features:
    # 0. login_hour (0-23)
    # 1. duration_minutes (float, active session duration)
    # 2. pages_visited (int)
    # 3. data_transfer_kb (float)
    # 4. failed_logins (int, logins preceding this activity)
    
    np.random.seed(42)
    n_samples = 1000
    
    # Generate typical user baseline (97% of data)
    n_normal = int(n_samples * 0.97)
    normal_data = {
        'login_hour': np.random.choice(list(range(8, 18)) + list(range(18, 22)) + list(range(6, 8)), 
                                       p=[0.75/10]*10 + [0.15/4]*4 + [0.10/2]*2, size=n_normal), # business hours
        'duration_minutes': np.random.normal(loc=120.0, scale=45.0, size=n_normal),
        'pages_visited': np.random.poisson(lam=15, size=n_normal),
        'data_transfer_kb': np.random.normal(loc=5000.0, scale=1500.0, size=n_normal),
        'failed_logins': np.random.choice([0, 1], p=[0.97, 0.03], size=n_normal)
    }
    # Clean bounds
    normal_data['duration_minutes'] = np.clip(normal_data['duration_minutes'], 5, 480)
    normal_data['data_transfer_kb'] = np.clip(normal_data['data_transfer_kb'], 100, 20000)
    
    df_normal = pd.DataFrame(normal_data)
    
    # Generate anomalies (3% of data)
    n_anomalies = n_samples - n_normal
    anomaly_data = {
        'login_hour': np.random.choice([0, 1, 2, 3, 4, 5, 23], size=n_anomalies), # late night
        'duration_minutes': np.random.uniform(500, 1440, size=n_anomalies),       # long hours
        'pages_visited': np.random.randint(150, 800, size=n_anomalies),           # heavy browsing/scraping
        'data_transfer_kb': np.random.uniform(100000, 5000000, size=n_anomalies), # massive exfiltration
        'failed_logins': np.random.randint(3, 10, size=n_anomalies)               # high fail rate
    }
    df_anomaly = pd.DataFrame(anomaly_data)
    
    df_all = pd.concat([df_normal, df_anomaly], ignore_index=True)
    df_all.to_csv(os.path.join(Config.DATASETS_DIR, 'behavior_dataset.csv'), index=False)
    
    # Train Isolation Forest
    # contamination represents expected anomaly rate (~3%)
    iforest = IsolationForest(n_estimators=100, contamination=0.03, random_state=42)
    iforest.fit(df_all)
    
    # Save model artifact
    joblib.dump(iforest, os.path.join(Config.MODELS_DIR, 'behavior_anomaly_model.joblib'))
    print("Behavior Anomaly Detector (Isolation Forest) trained and saved.")

if __name__ == '__main__':
    ensure_dirs()
    train_phishing_model()
    train_web_attack_classifier()
    train_behavior_anomaly_detector()
    print("All ML Models Trained Successfully!")
