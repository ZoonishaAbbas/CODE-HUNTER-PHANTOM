@echo off
cd /d "%~dp0"
if not exist venv\Scripts\python.exe (
  echo Create venv first: py -m venv venv
  pause
  exit /b 1
)
venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8088
pause
