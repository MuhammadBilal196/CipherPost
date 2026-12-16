@echo off
setlocal
cd /d "%~dp0"
set "PYTHON_CMD=python"
if exist ".venv\Scripts\python.exe" set "PYTHON_CMD=.venv\Scripts\python.exe"
"%PYTHON_CMD%" -c "import cryptography, flask" >nul 2>&1
if errorlevel 1 (
  echo Install the Python packages first using the steps in README.md
  pause
  exit /b 1
)
"%PYTHON_CMD%" app.py
if errorlevel 1 pause
