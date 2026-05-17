import sqlite3
import os
from datetime import datetime

DB_PATH = "keyshield.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        keystroke TEXT,
        window_title TEXT
    )
    ''')

    cursor.execute('''
    CREATE TABLE IF NOT EXISTS detections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        detected_type TEXT,
        confidence INTEGER,
        window_title TEXT,
        application_name TEXT,
        redacted_value TEXT,
        severity TEXT
    )
    ''')

    conn.commit()
    conn.close()

def log_keystroke(timestamp: str, keystroke: str, window_title: str):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('INSERT INTO logs (timestamp, keystroke, window_title) VALUES (?, ?, ?)',
                   (timestamp, keystroke, window_title))
    conn.commit()
    conn.close()

def log_detection(detection: dict):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
    INSERT INTO detections (timestamp, detected_type, confidence, window_title, application_name, redacted_value, severity)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (
        detection['timestamp'],
        detection['detected_type'],
        detection['confidence'],
        detection['window_title'],
        detection['application_name'],
        detection['redacted_value'],
        detection['severity']
    ))
    conn.commit()
    conn.close()

def get_recent_detections(limit=50):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM detections ORDER BY id DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()
    
    keys = ['id', 'timestamp', 'detected_type', 'confidence', 'window_title', 'application_name', 'redacted_value', 'severity']
    return [dict(zip(keys, row)) for row in rows]
