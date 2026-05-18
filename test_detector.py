from backend.detector import SensitiveDataDetector
from backend.database import get_recent_detections, init_db
import time

init_db()
detector = SensitiveDataDetector()

print("--- Testing Context-Aware Engine ---")

def simulate_typing(text, window):
    for char in text:
        if char == " ":
            char = "[SPACE]"
        detector.add_keystroke(char, window)
        
# 1. Phone followed by OTP sequence
simulate_typing("my phone is 9876543210 ", "Chat Window")
simulate_typing("code 4832 ", "Verification")

# 2. Bank followed by Expiry sequence
simulate_typing("account 123456789012 ", "Banking App")
simulate_typing("expires 09/26 ", "Banking App")

# 3. Email followed by Password
simulate_typing("user@gmail.com ", "Login")
simulate_typing("StrongPass#99 ", "Login")

print("\nDetections in DB:")
for d in get_recent_detections():
    print(f"- [{d['severity']}] {d['detected_type']} (Score: {d['confidence']}): {d['redacted_value']} in {d['window_title']}")
