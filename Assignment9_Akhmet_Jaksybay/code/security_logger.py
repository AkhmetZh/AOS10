from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List


class SecurityLogger:
    def __init__(self, log_path: str | Path = "security_log.txt", failed_login_threshold: int = 3):
        self.log_path = Path(log_path)
        self.failed_login_threshold = failed_login_threshold
        self.failed_logins: Dict[str, int] = defaultdict(int)
        self.unauthorized_delete_attempts: Dict[str, int] = defaultdict(int)
        self.alerts: List[str] = []
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _timestamp(self) -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def log(self, event_type: str, message: str) -> None:
        line = f"[{self._timestamp()}] {event_type}: {message}"
        with self.log_path.open("a", encoding="utf-8") as file:
            file.write(line + "\n")
        print(line)

    def login_success(self, username: str) -> None:
        self.failed_logins[username] = 0
        self.log("LOGIN SUCCESS", username)

    def login_failed(self, username: str) -> None:
        self.failed_logins[username] += 1
        self.log("LOGIN FAILED", username)
        if self.failed_logins[username] >= self.failed_login_threshold:
            alert = f"WARNING: Multiple failed login attempts detected for user {username}"
            self.alerts.append(alert)
            self.log("SUSPICIOUS ACTIVITY", alert)

    def file_operation(self, username: str, operation: str, filename: str) -> None:
        self.log("FILE OPERATION", f"{username} performed {operation.upper()} on {filename}")

    def access_denied(self, username: str, operation: str, filename: str) -> None:
        self.log("ACCESS DENIED", f"{username} attempted {operation.upper()} {filename}")
        if operation.lower() == "delete":
            self.unauthorized_delete_attempts[username] += 1
            alert = f"WARNING: Unauthorized delete attempt detected for user {username}"
            self.alerts.append(alert)
            self.log("SUSPICIOUS ACTIVITY", alert)

    def analyze_log(self) -> dict:
        lines = []
        if self.log_path.exists():
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return {
            "total_events": len(lines),
            "login_success": sum("LOGIN SUCCESS" in line for line in lines),
            "login_failed": sum("LOGIN FAILED" in line for line in lines),
            "access_denied": sum("ACCESS DENIED" in line for line in lines),
            "suspicious_activities": sum("SUSPICIOUS ACTIVITY" in line for line in lines),
            "alerts": self.alerts,
        }


if __name__ == "__main__":
    logger = SecurityLogger("../logs/security_log.txt")
    logger.login_success("admin")
    logger.login_failed("guest")
    logger.login_failed("guest")
    logger.login_failed("guest")
    logger.access_denied("guest", "delete", "report.txt")
    logger.file_operation("admin", "read", "report.txt")
    print("\nLog analysis:")
    for key, value in logger.analyze_log().items():
        print(f"{key}: {value}")
