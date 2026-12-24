@echo off
REM Run backend and frontend checks for NETSCOPE AI 2.0
cd /d "%~dp0..\backend"
python -m pytest -q
if errorlevel 1 exit /b 1
cd /d "%~dp0..\frontend"
call npm run typecheck
if errorlevel 1 exit /b 1
call npm test
