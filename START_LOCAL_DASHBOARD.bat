@echo off
setlocal
cd /d "%~dp0"
set PYTHONPATH=%CD%\src

echo Starting AI-IDS local dashboard...
python -c "import scapy" >nul 2>&1
if errorlevel 1 (
  echo Installing Scapy for live capture...
  python -m pip install scapy
)

python -m ai_ids.local_server --port 8765 --open
if errorlevel 1 (
  echo.
  echo Dashboard failed to start. Make sure Python 3.10+ is installed.
  pause
)
endlocal
