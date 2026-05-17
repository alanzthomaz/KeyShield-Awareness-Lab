from backend.detector import SensitiveDataDetector
from backend.database import get_recent_detections
import time

detector = SensitiveDataDetector()

test_string = "my email is test@gmail.com and password is StrongPass#99 "

for char in test_string:
    if char == " ":
        char = "[SPACE]"
    detector.add_keystroke(char, "Terminal")

print("Detections in DB:")
print(get_recent_detections())
