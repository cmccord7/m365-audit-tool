@echo off
REM Double-click launcher for the M365 Security Audit tool
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python main.py
echo.
pause