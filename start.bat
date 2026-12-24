@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
title Cinema Watch Party - Auto Free SSL Server
cd /d "%~dp0"

:: Auto-elevate as Administrator (needed to open Windows Firewall ports 80 & 443)
net session >nul 2>&1
if errorlevel 1 (
    echo Requesting Administrator privileges for Firewall & Free IP SSL...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -WorkingDirectory '%~dp0' -Verb RunAs"
    exit /b
)

echo.
echo ============================================================
echo   Cinema Watch Party - Setup + Free Let's Encrypt IP SSL
echo ============================================================
echo.

:: Locate Python
set "PY_CMD="
where python >nul 2>&1 && set "PY_CMD=python"
if not defined PY_CMD (
    where py >nul 2>&1 && set "PY_CMD=py -3"
)
if not defined PY_CMD (
    color 0C
    echo [ERROR] Python 3 is not installed!
    echo Download from: https://www.python.org/downloads/
    echo Make sure to check "Add Python to PATH".
    echo.
    pause
    exit /b 1
)

:: Create virtual environment if missing
if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Creating Python virtual environment...
    %PY_CMD% -m venv .venv
    if errorlevel 1 (
        echo [WARN] Could not create .venv, using system Python directly.
        set "VENV_PY=%PY_CMD%"
    ) else (
        set "VENV_PY=.venv\Scripts\python.exe"
    )
) else (
    set "VENV_PY=.venv\Scripts\python.exe"
)

:: Install / verify required packages (flask + flask-sock + cryptography)
echo [2/3] Checking dependencies (flask, flask-sock, cryptography)...
%VENV_PY% -c "import flask, cryptography, flask_sock" >nul 2>&1
if errorlevel 1 (
    echo Installing requirements...
    %VENV_PY% -m pip install --upgrade pip >nul 2>&1
    %VENV_PY% -m pip install -r requirements.txt
    if errorlevel 1 (
        color 0C
        echo [ERROR] Failed to install dependencies!
        pause
        exit /b 1
    )
)

:: Choose HTTPS port (default 8443 so it never conflicts with Xray/VPN on port 443)
if not defined PORT set "PORT=8443"
set "HTTPS=1"

echo [3/3] Setting up Free Let's Encrypt IP SSL and starting HTTPS server on port %PORT%...
echo       (Port 80 is used briefly to verify IP ownership, then closed automatically)
echo.

%VENV_PY% app.py --https %*

if errorlevel 1 (
    echo.
    echo [EXIT] Server stopped with an error. Press any key to close...
    pause >nul
)
