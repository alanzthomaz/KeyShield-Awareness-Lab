KeyShield Awareness Lab
=======================

Cybersecurity Awareness & Sensitive Data Detection Platform
-----------------------------------------------------------

KeyShield Awareness Lab is a cybersecurity-focused educational project designed to detect and analyze potentially sensitive user input patterns such as passwords, email addresses, OTPs, usernames, phone numbers, UPI IDs, and other credential-like information.

The project demonstrates how cybersecurity monitoring systems and data leakage prevention (DLP) concepts work in real-world environments.

> ⚠️ Ethical Notice: This project is developed strictly for cybersecurity awareness, education, and authorized testing purposes only. It must never be used for malicious monitoring, spyware activity, unauthorized surveillance, or credential theft.

* * * * *

Features
========

Current Features
----------------

-   Real-time keystroke monitoring
-   Sensitive data pattern detection
-   Password-like string detection
-   Email detection
-   OTP detection
-   Phone number detection
-   Username detection
-   SQLite database logging
-   Frontend dashboard
-   Python backend processing
-   Regex-based detection engine
-   Alert generation system
-   Detection testing module

* * * * *

Detection Categories
====================
| Category | Example |
|----------|----------|
| Passwords | Alan@123 |
| Emails | demo@gmail.com |
| OTP Codes | 458921 |
| Phone Numbers | 9876543210 |
| Usernames | alan_user22 |
| Employee IDs | EMP293876 |
| Bank Account Numbers | 458712349876 |
| UPI IDs | demo@oksbi |
* * * * *

Project Architecture
====================

Keyboard Input

↓

Key Monitoring Engine

↓

Sensitive Data Detection Engine

↓

Alert Generation System

↓

SQLite Database Storage

↓

Frontend Dashboard Visualization

* * * * *

Technology Stack
================
| Layer | Technology |
|-------|-------------|
| Backend | Python |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Detection Engine | Regex Pattern Matching |

* * * * *

Project Structure
=================
```bash
KeyShield-Awareness-Lab/
│
├── backend/
│   ├── database.py          
│   ├── detector.py          
│   ├── keylogger.py        
│   ├── main.py              
│   └── requirements.txt     
│
├── frontend/
│   ├── app.js              
│   ├── index.html        
│   └── style.css            
│
├── keyshield.db           
│
└── test_detector.py
```
* * * * *

How It Works
============

1.  User input is monitored through the keyboard monitoring module.
2.  Captured input is sent to the detection engine.
3.  Regex-based detection scans for sensitive patterns.
4.  If suspicious or sensitive data is identified:
    -   An alert is generated
    -   The event is logged into SQLite
    -   The dashboard updates in real-time
5.  Detection data can later be analyzed for cybersecurity awareness and training.

* * * * *

Installation Guide
==================
## 1️⃣ Clone Repository

```bash
git clone https://github.com/alanzthomaz/KeyShield-Awareness-Lab.git

cd KeyShield-Awareness-Lab
```

---

## 2️⃣ Create Virtual Environment

### Linux/macOS

```bash
python3 -m venv venv

source venv/bin/activate
```

### Windows

```bash
python -m venv venv

venv\Scripts\activate
```

---

## 3️⃣ Install Requirements

```bash
pip install -r backend/requirements.txt
```

---

## 4️⃣ Run Backend

```bash
python backend/main.py

python -m backend.main
```

---

## 5️⃣ Then Run

Open:

```bash
uvicorn backend.main:app --reload
```
---

## Open the Web Application

Open your browser and visit:

```text
http://localhost:8000/
```
* * * * *

Future Improvements Roadmap
===========================

UI & Dashboard
--------------

-   Live analytics charts
-   Alert filtering system
-   Searchable logs
-   Export reports as PDF/CSV

* * * * *

Security Enhancements
---------------------

-   AI-based sensitive data detection
-   Encrypted database storage
-   Clipboard monitoring awareness
-   URL safety detection
-   Browser activity awareness
-   Real-time alert notifications
-   Advanced regex intelligence engine

* * * * *
---

# Author

**Alan Thomas**

- GitHub: https://github.com/alanzthomaz
