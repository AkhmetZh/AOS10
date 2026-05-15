from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict

try:
    from security_logger import SecurityLogger
except ImportError:
    SecurityLogger = None


class SecureAuthenticationSystem:
    def __init__(self, database_path: str | Path = "users.json", logger=None, max_failed_attempts: int = 3):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_failed_attempts = max_failed_attempts
        self.logger = logger
        self.users: Dict[str, dict] = self._load_users()

    def _load_users(self) -> Dict[str, dict]:
        if not self.database_path.exists():
            return {}
        with self.database_path.open("r", encoding="utf-8") as file:
            return json.load(file)

    def _save_users(self) -> None:
        with self.database_path.open("w", encoding="utf-8") as file:
            json.dump(self.users, file, indent=4)

    @staticmethod
    def _hash_password(password: str, salt: str) -> str:
        raw = f"{salt}:{password}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def register_user(self, username: str, password: str, role: str = "User") -> bool:
        username = username.strip()
        if not username or not password:
            raise ValueError("Username and password cannot be empty.")
        if username in self.users:
            print(f"Registration failed: user '{username}' already exists.")
            return False
        salt = os.urandom(16).hex()
        self.users[username] = {
            "password_hash": self._hash_password(password, salt),
            "salt": salt,
            "role": role,
            "failed_attempts": 0,
            "locked": False,
            "created_at": datetime.now().isoformat(timespec="seconds"),
        }
        self._save_users()
        print(f"User successfully registered: {username} ({role})")
        return True

    def login(self, username: str, password: str) -> bool:
        user = self.users.get(username)
        if user is None:
            print("Access denied: unknown user.")
            if self.logger:
                self.logger.login_failed(username)
            return False
        if user.get("locked", False):
            print("Account temporarily locked.")
            if self.logger:
                self.logger.login_failed(username)
            return False
        expected_hash = user["password_hash"]
        provided_hash = self._hash_password(password, user["salt"])
        if provided_hash == expected_hash:
            user["failed_attempts"] = 0
            self._save_users()
            print("Access granted.")
            if self.logger:
                self.logger.login_success(username)
            return True
        user["failed_attempts"] += 1
        print("Access denied: incorrect password.")
        if user["failed_attempts"] >= self.max_failed_attempts:
            user["locked"] = True
            print("Account temporarily locked.")
        self._save_users()
        if self.logger:
            self.logger.login_failed(username)
        return False


if __name__ == "__main__":
    log_file = Path(__file__).resolve().parent.parent / "logs" / "security_log.txt"
    data_file = Path(__file__).resolve().parent.parent / "data" / "users.json"
    if log_file.exists():
        log_file.unlink()
    if data_file.exists():
        data_file.unlink()
    logger = SecurityLogger(log_file) if SecurityLogger else None
    auth = SecureAuthenticationSystem(data_file, logger=logger)

    print("=== USER REGISTRATION ===")
    auth.register_user("admin", "Admin@123", role="Admin")
    auth.register_user("student", "Student@123", role="User")
    auth.register_user("guest", "Guest@123", role="Guest")

    print("\n=== SUCCESSFUL LOGIN ===")
    auth.login("admin", "Admin@123")

    print("\n=== FAILED LOGIN AND ACCOUNT LOCK ===")
    auth.login("guest", "wrong1")
    auth.login("guest", "wrong2")
    auth.login("guest", "wrong3")
    auth.login("guest", "Guest@123")

    print("\n=== DATABASE CONTENT CHECK ===")
    print(data_file.read_text(encoding="utf-8"))
