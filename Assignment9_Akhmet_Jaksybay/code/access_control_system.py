from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Set

try:
    from security_logger import SecurityLogger
except ImportError:
    SecurityLogger = None


@dataclass
class User:
    username: str
    role: str


@dataclass
class FileObject:
    filename: str
    content: str
    owner: str


class PermissionErrorOS(Exception):
    pass


class AccessController:
    def __init__(self, logger=None):
        self.role_permissions: Dict[str, Set[str]] = {
            "Admin": {"read", "write", "delete"},
            "User": {"read", "write"},
            "Guest": {"read"},
        }
        self.files: Dict[str, FileObject] = {}
        self.logger = logger

    def add_file(self, file_object: FileObject) -> None:
        self.files[file_object.filename] = file_object

    def check_permission(self, user: User, operation: str, filename: str) -> None:
        if filename not in self.files:
            raise FileNotFoundError(f"File '{filename}' does not exist.")
        allowed = self.role_permissions.get(user.role, set())
        if operation not in allowed:
            if self.logger:
                self.logger.access_denied(user.username, operation, filename)
            raise PermissionErrorOS(f"[{user.role.upper()}] Access denied: {operation} operation not permitted")

    def read_file(self, user: User, filename: str) -> str:
        self.check_permission(user, "read", filename)
        if self.logger:
            self.logger.file_operation(user.username, "read", filename)
        message = f"[{user.role.upper()}] Access granted: read {filename} -> {self.files[filename].content}"
        print(message)
        return self.files[filename].content

    def write_file(self, user: User, filename: str, new_content: str) -> None:
        self.check_permission(user, "write", filename)
        self.files[filename].content = new_content
        if self.logger:
            self.logger.file_operation(user.username, "write", filename)
        print(f"[{user.role.upper()}] Access granted: write {filename}")

    def delete_file(self, user: User, filename: str) -> None:
        self.check_permission(user, "delete", filename)
        del self.files[filename]
        if self.logger:
            self.logger.file_operation(user.username, "delete", filename)
        print(f"[{user.role.upper()}] Access granted: delete {filename}")


def run_demo() -> None:
    log_file = Path(__file__).resolve().parent.parent / "logs" / "security_log.txt"
    logger = SecurityLogger(log_file) if SecurityLogger else None
    controller = AccessController(logger=logger)
    controller.add_file(FileObject("report.txt", "Confidential AOS report", owner="admin"))
    controller.add_file(FileObject("notes.txt", "Public lecture notes", owner="student"))

    admin = User("admin", "Admin")
    student = User("student", "User")
    guest = User("guest", "Guest")

    print("=== RBAC FILE ACCESS DEMO ===")
    controller.read_file(admin, "report.txt")
    controller.write_file(student, "notes.txt", "Updated notes by student")
    controller.read_file(guest, "notes.txt")

    for operation in ["write", "delete"]:
        try:
            if operation == "write":
                controller.write_file(guest, "report.txt", "Guest modification")
            else:
                controller.delete_file(guest, "report.txt")
        except (PermissionErrorOS, FileNotFoundError) as error:
            print(error)

    controller.delete_file(admin, "report.txt")
    print("Remaining files:", list(controller.files.keys()))


if __name__ == "__main__":
    run_demo()
