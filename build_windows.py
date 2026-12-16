"""Build from the source directory on Windows with PyInstaller installed."""
import subprocess
import sys
from pathlib import Path

if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm",
                    "--onefile", "--noupx", "--name", "CipherPost",
                    "--add-data", "static:static", "--add-data", "templates:templates",
                    "--add-data", "samples:samples", "app.py"], cwd=root, check=True)
