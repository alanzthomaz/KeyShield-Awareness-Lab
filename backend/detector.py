import re
import datetime
from .database import log_detection

PATTERNS = {
    'EMAIL': r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}',
    'PHONE': r'\b[6-9]\d{9}\b',
    'OTP': r'\b\d{4,8}\b',
    'UPI': r'\b[a-zA-Z0-9._-]{2,}@(oksbi|okaxis|okicici|ybl|paytm|apl|ibl|axl|okhdfcbank)\b',
    'EMPLOYEE_ID': r'\b[A-Z]{2,5}\d{3,10}\b',
    'USERNAME': r'\b[a-zA-Z][a-zA-Z0-9._-]{4,20}\b',
    'BANK_ACCOUNT': r'\b\d{9,18}\b',
    'CREDIT_CARD': r'\b(?:\d[ -]*?){13,19}\b',
    'PASSWORD': r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&^#()_+\-=])[A-Za-z\d@$!%*?&^#()_+\-=]{8,}$'
}

BASE_SCORES = {
    'EMAIL': 90,
    'PHONE': 80,
    'OTP': 70,
    'UPI': 90,
    'EMPLOYEE_ID': 85,
    'USERNAME': 60,
    'BANK_ACCOUNT': 90,
    'CREDIT_CARD': 98,
    'PASSWORD': 95
}

CONTEXT_KEYWORDS = [
    'password', 'login', 'otp', 'verification', 'cvv', 'card', 'bank', 
    'employee', 'userid', 'username', 'account', 'auth', 'sign in'
]

class SensitiveDataDetector:
    def __init__(self):
        self.buffer = ""
        self.window_history = []
        self.max_buffer_size = 200
        self.reported = set()

    def add_keystroke(self, char: str, window_title: str):
        # Handle backspace and space/enter
        if char == '[BACKSPACE]':
            self.buffer = self.buffer[:-1]
        elif char in ['[SPACE]', '[ENTER]', '[TAB]']:
            self.buffer += " "
        elif not char.startswith('['):
            self.buffer += char

        # Keep context window history
        if not self.window_history or self.window_history[-1] != window_title:
            self.window_history.append(window_title)
            if len(self.window_history) > 5:
                self.window_history.pop(0)

        # Truncate buffer if it gets too long
        if len(self.buffer) > self.max_buffer_size:
            self.buffer = self.buffer[-self.max_buffer_size:]

        # Detect
        return self.detect(window_title)

    def calculate_confidence(self, detected_type, match_str, window_title):
        score = BASE_SCORES.get(detected_type, 50)
        
        # Context based scoring
        context_str = (self.buffer + " " + window_title).lower()
        for kw in CONTEXT_KEYWORDS:
            if kw in context_str:
                score += 10
                break # Add once
                
        # Length/Entropy adjustments
        if detected_type == 'PASSWORD':
            if len(match_str) > 12:
                score += 5
        elif detected_type == 'OTP':
            if 'otp' in context_str or 'verification' in context_str:
                score += 20
            else:
                score -= 20 # Standalone numbers are likely not OTP unless context says so

        return min(score, 100)

    def redact(self, text, detected_type):
        if len(text) <= 4:
            return '*' * len(text)
        elif detected_type in ['EMAIL', 'UPI']:
            parts = text.split('@')
            if len(parts) == 2:
                return f"{parts[0][:2]}***@{parts[1]}"
            return text[:2] + "***" + text[-2:]
        elif detected_type == 'CREDIT_CARD':
            clean_num = text.replace(" ", "").replace("-", "")
            return f"**** **** **** {clean_num[-4:]}"
        else:
            return text[:2] + "*" * (len(text)-4) + text[-2:]

    def detect(self, current_window):
        words = self.buffer.split()
        if not words:
            return None
            
        last_word = words[-1]
        
        detections = []
        
        for ptype, pattern in PATTERNS.items():
            matches = re.finditer(pattern, last_word)
            for match in matches:
                matched_str = match.group()
                
                # Check if we already reported this exact match recently
                report_key = f"{ptype}:{matched_str}"
                if report_key in self.reported:
                    continue
                    
                confidence = self.calculate_confidence(ptype, matched_str, current_window)
                
                # Only log if confidence is reasonably high (e.g. > 50)
                if confidence > 50:
                    severity = 'HIGH' if confidence >= 90 else 'MEDIUM'
                    
                    detection_data = {
                        'timestamp': datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        'detected_type': ptype,
                        'confidence': confidence,
                        'window_title': current_window,
                        'application_name': 'Unknown',
                        'redacted_value': self.redact(matched_str, ptype),
                        'severity': severity
                    }
                    
                    self.reported.add(report_key)
                    if len(self.reported) > 100:
                        self.reported.clear() # Prevent memory leak
                    
                    log_detection(detection_data)
                    detections.append(detection_data)
                    
        return detections if detections else None
