import json
import time
import os
from dotenv import load_dotenv

class FileLogger:
    def __init__(self, log_file):
        self.log_file = log_file
        load_dotenv(os.path.join(os.path.dirname(__file__), '../../.env'))

    def extract_features(self, text):
        text = text.lower()

        return {
            "length": len(text),
            "num_quotes": text.count("'"),
            "num_dashes": text.count("--"),
            "num_angles": text.count("<"),
            "has_sql_keywords": int(any(k in text for k in ["select", "union", "or 1=1", "drop", "insert"])),
            "has_script": int("<script" in text or "javascript:" in text or "onerror" in text)
        }

    def log_event(self, service, src_ip, src_port, data):
        payload = data.get("payload", "")
        path = data.get("path", "")

        full_text = (path + " " + payload).lower()

        event = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "service": service,
            "src_ip": src_ip,
            "src_port": src_port,
            "path": path,
            "payload": payload,
            "features": self.extract_features(full_text)
        }

        # ✅ JSON Lines (NDJSON) — أهم سطر في المشروع
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")