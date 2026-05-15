from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
for script in ["secure_authentication.py", "access_control_system.py", "security_logger.py"]:
    print("\n" + "=" * 20 + f" RUNNING {script} " + "=" * 20)
    subprocess.run([sys.executable, str(ROOT / script)], check=True)
