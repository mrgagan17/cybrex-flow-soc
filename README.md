# 🛡️ AI-Powered Cyber Risk Intelligence, Detection, Prevention & Automated Response Platform for SMEs

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Framework-Flask_2.2%2B-black.svg?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![MySQL](https://img.shields.io/badge/Database-MySQL-orange.svg?logo=mysql&logoColor=white)](https://www.mysql.com/)
[![Scikit-Learn](https://img.shields.io/badge/ML-Scikit--Learn-F7931E.svg?logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Ollama](https://img.shields.io/badge/GenAI-Ollama_Llama_3-000000.svg?logo=ollama&logoColor=white)](https://ollama.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An enterprise-ready, open-source, and offline-capable cybersecurity dashboard combining **SIEM** (Security Information & Event Management) and **SOAR** (Security Orchestration, Automation, and Response) capabilities, tailored specifically for Small and Medium-sized Enterprises (SMEs).

The platform serves as an automated Security Operations Center (SOC) dashboard. It ingests enterprise log feeds, correlates them against rules and serialized Machine Learning models, generates plain-language threat explainers via a local Ollama (Llama 3) AI analyst, automates network containment (firewall rule injection & compromised account lockout), and compiles official PDF incident briefs.

---

## 📑 Table of Contents
- [✨ Key Features](#-key-features)
- [📸 Screenshots](#-screenshots)
- [🏗️ System Architecture](#️-system-architecture)
- [🛠️ Technology Stack](#️-technology-stack)
- [📂 Project Directory Structure](#-project-directory-structure)
- [⚙️ Setup & Installation](#️-setup--installation)
- [🚀 Running the Platform](#-running-the-platform)
- [🔑 Default RBAC Credentials](#-default-rbac-credentials)
- [🧪 Live Demonstration Scenarios](#-live-demonstration-scenarios)
- [⚙️ Configuration & Environment Variables](#️-configuration--environment-variables)
- [🔒 Security & Safe Deployment](#-security--safe-deployment)
- [📜 License](#-license)

---

## ✨ Key Features

* **Multi-Format SIEM Ingestion Engine**: Normalizes and ingests employee login records, SSH authentication logs, email security feeds, and web server logs from CSV, JSON, and raw TXT files.
* **SOAR Automated Playbooks**: Triggers automated mitigation whenever a threat score crosses **75%**:
  * Blacklists the attacker's IP in the database and generates host firewall rules (`netsh` on Windows / `iptables` on Linux).
  * Automatically locks compromised accounts after brute-force spikes.
  * Compiles downloadable forensic PDF incident reports.
* **Trained Machine Learning Classifiers**:
  * **Web Attack Classifier**: Random Forest + Logistic Regression ensemble detecting SQL Injection, XSS, and command injection attacks.
  * **User Behavior Anomaly Detector**: Isolation Forest model detecting aberrant login hours, abnormal geographic access, and abnormal transaction spikes.
  * **Phishing Scanner**: TF-IDF vectorizer + Naive Bayes/SVM engine classifying email content into Safe, Suspicious, or Phishing.
* **Local Malware Reputation Engine**: Calculates client-side SHA-256 signatures of uploaded files and matches them against an internal threat intelligence registry of known malware signatures (including EICAR test string).
* **Local Generative AI Analyst (Ollama Llama 3)**: Queries a local Ollama instance for plain-language, non-technical threat breakdowns, impact summaries, root cause explanations, and immediate remediation steps. Includes a transparent rule-based heuristic fallback if Ollama is not active.
* **Interactive SOC Command Center**: Dark-mode glassmorphic interface with interactive Leaflet.js attack origin maps, Chart.js trend curves, and real-time metric monitors.
* **Threat Intel (IOC) Manager**: Full CRUD operations for IP blacklists, malicious domains, and file signatures.
* **SOC Assistant Chatbot**: Integrated virtual assistant capable of reporting platform telemetry, explaining threat vectors, and assisting security operators.
* **SMTP Email Notifications & Password Recovery**: Automated alerts and tokenized password reset links sent via configurable SMTP.

---

## 📸 Screenshots

| SOC Dashboard | Log Ingestion & Malware Analysis |
| :---: | :---: |
| ![SOC Dashboard](screenshots/dashboard.png) | ![Log Ingestion](screenshots/log_ingestion.png) |

| Threat Investigation Queue | SOAR Incident Response & Reports |
| :---: | :---: |
| ![Threat Alerts](screenshots/threat_alerts.png) | ![SOAR Incidents](screenshots/soar_incidents.png) |

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Log Files: CSV / JSON / TXT] --> B[Log Ingestion & Normalizer]
    B --> C[(MySQL Database)]
    C --> D[Threat Detection & Correlation Engine]
    
    D --> E[ML Ensembles: RF / IsolationForest / TF-IDF]
    D --> F[Local Threat Intel Registry]
    
    E & F --> G{Threat Score >= 75%?}
    
    G -->|Yes| H[SOAR Playbook Engine]
    H --> H1[Firewall Drop Rule]
    H --> H2[Account Lockout]
    H --> H3[Automated PDF Incident Report]
    H --> H4[SMTP Security Alert]
    
    G -->|No| I[Informational / Medium Alert]
    
    D --> J[Local Ollama Llama 3 / Heuristic Explainer]
    J --> K[SOC Analytics UI & Interactive Dashboard]
```

---

## 🛠️ Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend** | Python 3.10+, Flask, Flask-Login, Flask-WTF, Werkzeug, PyMySQL |
| **Database** | MySQL 8.0+ |
| **Machine Learning** | Scikit-Learn, Pandas, NumPy, Joblib |
| **Generative AI** | Ollama (Llama 3), Requests (Offline Heuristic Fallback Engine) |
| **PDF Generation** | ReportLab |
| **Frontend** | HTML5, CSS3 (Glassmorphism), Vanilla JavaScript, Chart.js, Leaflet.js |
| **Security** | bcrypt, CSRF protection, RBAC (Role-Based Access Control) |

---

## 📂 Project Directory Structure

```text
cyber_project/
│
├── app.py                      # Flask Application Entry Point & Route Handlers
├── config.py                   # Central Application Configuration & DB Connection
├── init_db.py                  # Database Schema Migration & Seeding Script
├── train_models.py             # Machine Learning Training & Model Serialization
├── simulate_ingestion.py       # Terminal Simulation Script for End-to-End Demo
├── requirements.txt            # Python Dependencies
├── .env.example                # Example Environment Variables Template
├── smtp_config.example.json    # Example SMTP Email Configuration Template
├── .gitignore                  # Git Ignore Rules (Protects secrets & venv)
│
├── datasets/                   # Sample Datasets & Training Corpora
│   ├── sample_web_logs.csv     # Web attacks sample upload file
│   ├── sample_brute_force.txt  # SSH authentication failure sample log
│   ├── sample_emails.json      # Sample phishing & safe email templates
│   ├── behavior_dataset.csv    # User behavior anomaly training set
│   ├── phishing_dataset.csv    # Phishing corpus
│   └── web_access_dataset.csv  # Web access baseline dataset
│
├── trained_models/             # Pre-trained Serialized Models (.joblib)
│   ├── web_rf_model.joblib
│   ├── web_lr_model.joblib
│   ├── behavior_anomaly_model.joblib
│   ├── phishing_vectorizer.joblib
│   └── phishing_model.joblib
│
├── modules/                    # Core Modular Architecture
│   ├── auth.py                 # RBAC, Authentication & Session Management
│   ├── log_ingestion.py        # Multi-format Ingestion & Normalizer
│   ├── threat_detection.py     # Threat Scoring & Alert Pipeline
│   ├── prevention_engine.py    # SOAR Playbooks (IP Banning, User Lockouts)
│   ├── ml_prediction.py        # Web Exploit Feature Extraction & Inference
│   ├── anomaly_detection.py    # Isolation Forest Anomaly Inference
│   ├── phishing_detector.py    # NLP Phishing Classifier
│   ├── malware_checker.py      # SHA-256 Reputation Scanner
│   ├── ai_explainer.py         # Ollama Llama 3 Connector & Fallback Logic
│   ├── chatbot.py              # SOC Assistant Query Engine
│   ├── bruteforce_protection.py# Login Attempt & Rate Limiter
│   ├── email_sender.py         # SMTP Mail Dispatcher
│   ├── pdf_generator.py        # ReportLab Forensic Incident Exporter
│   └── automation.py           # Background Threat Analysis Scheduler
│
├── templates/                  # Frontend Jinja2 HTML Templates
│   ├── base.html               # Master Layout & Navigation
│   ├── dashboard.html          # SOC Live Telemetry & Threat Map
│   ├── alerts.html             # Threat Alert Center & Containment Actions
│   ├── incidents.html          # SOAR Incident History & PDF Downloads
│   ├── upload_logs.html        # SIEM Ingestion & File Scanner Portal
│   ├── threat_intel.html       # Indicators of Compromise (IOC) Management
│   ├── chatbot.html            # AI Analyst Chat Panel
│   ├── profile.html            # User Profile & Password Update
│   ├── login.html              # Authentication Portal
│   ├── register.html           # User Registration
│   ├── forgot_password.html    # Password Reset Request
│   └── reset_password.html     # Secure Token Verification
│
├── static/
│   └── css/
│       └── index.css           # Modern Dark-Mode Glassmorphism Design System
│
├── reports/                    # Generated Incident Reports (.gitkeep tracked)
└── uploads/                    # Runtime Upload Directory (.gitkeep tracked)
```

---

## ⚙️ Setup & Installation

### Step 1: Clone the Repository
```bash
git clone https://github.com/YOUR_USERNAME/YOUR_REPOSITORY.git
cd YOUR_REPOSITORY
```

### Step 2: Configure Python Virtual Environment
```bash
# Windows
python -m venv venv
.\venv\Scripts\Activate.ps1

# Linux / macOS
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Required Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Configure Database & Environment
1. Ensure **MySQL Server** is running locally (default port: `3306`).
2. Copy `.env.example` to `.env` (or configure via environment variables):
   ```bash
   # Windows (PowerShell)
   Copy-Item .env.example .env

   # Linux / macOS
   cp .env.example .env
   ```
3. Update `.env` with your MySQL root password and preferred settings.

### Step 5: Initialize Schema & Seed Data
Run the migration script to automatically create the `cyber_dashboard` database, build all relational tables, and insert default user accounts and threat intelligence seeds:
```bash
python init_db.py
```

### Step 6: Train Machine Learning Classifiers
Generate and serialize the Scikit-Learn models:
```bash
python train_models.py
```
*(Pre-trained binaries are also included in `trained_models/` for immediate testing).*

### Step 7: (Optional) Local Generative AI via Ollama
To enable local AI threat analysis:
1. Download and install **Ollama** from [ollama.com](https://ollama.com).
2. Pull the **Llama 3** model:
   ```bash
   ollama pull llama3
   ```
3. Keep the Ollama service running. The application connects automatically to `http://localhost:11434`.
> *Note: If Ollama is not running, the application seamlessly switches to its built-in rule-based heuristic explainer so all features work 100% offline.*

---

## 🚀 Running the Platform

Launch the Flask development server:
```bash
python app.py
```
Open your browser and navigate to:
**`http://localhost:5000`**

---

## 🔑 Default RBAC Credentials

The platform includes seeded accounts for testing Role-Based Access Control:

| Username | Password | Role | Permissions |
| :--- | :--- | :--- | :--- |
| **`admin`** | `Admin@123` | **Admin** | Full system control. Ingest logs, block/unblock IPs, unlock users, add/delete IOCs, trigger playbooks. |
| **`analyst`** | `Analyst@123` | **Security Analyst** | Audit and triage. Ingest logs, resolve alerts, manually trigger containment actions. |
| **`viewer`** | `Viewer@123` | **Viewer** | Read-only access. View dashboards, inspect threat alerts, converse with AI analyst. |

---

## 🧪 Live Demonstration Scenarios

### Scenario A: SIEM Log Ingestion & Real-Time Correlation
1. Log in as `admin`.
2. Navigate to **Log Ingestion**.
3. Select **Web Server Logs** and upload `datasets/sample_web_logs.csv`.
4. Click **Parse Logs**. The engine correlates entries against SQLi and XSS patterns using rules and the RandomForest model.
5. Check the **SOC Dashboard** and **Threat Alerts** to view generated alerts, ML confidence percentages, and AI threat explanations.

### Scenario B: Automated SOAR Incident Response
1. Under **Log Ingestion**, choose **Authentication Logs**.
2. Upload `datasets/sample_brute_force.txt` (simulating 6 rapid SSH failures from IP `185.220.101.8`).
3. The platform computes a threat score exceeding `75.0` and triggers an automated playbook:
   * Blacklists attacker IP `185.220.101.8`.
   * Simulates firewall block command execution.
   * Locks targeted user `engineering_dev`.
   * Automatically generates a forensic PDF report.
4. Navigate to **SOAR Incidents** to review actions taken and click **Download PDF**.

### Scenario C: Client-Side Malware Reputation Scanner
1. On the **Log Ingestion** screen, use the **Malware Hash Reputation Scanner** panel.
2. Upload any local file to calculate its SHA-256 fingerprint.
3. Test with the standard EICAR anti-malware test signature to trigger a Critical verdict with mitigation instructions.

### Scenario D: Phishing Email Classifier
1. Scroll to the **Phishing Classifier** tool on the Log Ingestion page.
2. Copy sample templates from `datasets/sample_emails.json` (e.g., credential harvesting or CEO fraud).
3. Click **Classify Phishing Risk** to receive instant NLP classification (Safe / Suspicious / Phishing).

### Scenario E: AI Virtual Security Analyst
1. Open the **AI Analyst Chat** tab.
2. Click **"Get Security Status Report"** for an executive breakdown of active alerts, blocked endpoints, and risk metrics.
3. Ask security questions (e.g., *"How do I protect against credential stuffing?"*) to interact with the model.

---

## ⚙️ Configuration & Environment Variables

Key parameters in `config.py` can be set via environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SECRET_KEY` | *(dev-key)* | Flask session signing secret key |
| `MYSQL_HOST` | `localhost` | MySQL database host |
| `MYSQL_PORT` | `3306` | MySQL database port |
| `MYSQL_USER` | `root` | Database username |
| `MYSQL_PASSWORD`| `""` | Database password |
| `MYSQL_DB` | `cyber_dashboard` | Database schema name |
| `SIMULATION_MODE` | `True` | `True` simulates OS firewall changes; `False` executes live firewall rules |
| `AUTO_PREVENT_THRESHOLD` | `75.0` | Threat score threshold (0-100) to fire SOAR containment |
| `MAX_LOGIN_ATTEMPTS` | `5` | Maximum failed logins before account lock |

---

## 🔒 Security & Safe Deployment

> [!WARNING]
> **Never commit real credentials to GitHub.**
> * Never commit your live `smtp_config.json` containing active email passwords.
> * Use environment variables or `.env` for database passwords and Flask secret keys.
> * Verify that `.gitignore` excludes `venv/`, `__pycache__/`, `database.db`, and generated incident PDFs.

---

## 📜 License

This project is licensed under the [MIT License](LICENSE).
