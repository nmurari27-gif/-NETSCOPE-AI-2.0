@echo off
REM Start the NETSCOPE AI 2.0 FastAPI backend on 127.0.0.1:8000
cd /d "%~dp0..\backend"
set "NETSCOPE_PORT=%~1"
if "%NETSCOPE_PORT%"=="" set "NETSCOPE_PORT=8000"
python -m uvicorn main:app --host 127.0.0.1 --port %NETSCOPE_PORT%
