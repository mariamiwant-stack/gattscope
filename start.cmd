@echo off
cd /d "%~dp0"
title GATTScope

echo.
echo   ====================================================
echo     GATTScope  (BLE Recon Workbench)
echo   ====================================================
echo.

where node >nul 2>nul
if errorlevel 1 (
  echo   [ERROR] Node.js not found in PATH.
  echo   Install Node.js 18+ from https://nodejs.org and run again.
  echo.
  pause
  exit /b 1
)
for /f "delims=" %%v in ('node --version') do set NODEVER=%%v
echo   [OK] Node.js %NODEVER%

if not exist "db\oui.json" (
  echo   [..] DB not found - building from manuf.txt
  node build-db.js
)
if exist "db\oui.json" (
  echo   [OK] Vendor DB ready
) else (
  echo   [!]  Vendor DB missing - vendor info will be limited
)

echo.
echo   URL:  http://127.0.0.1:8787/pentest
echo   Browser opens automatically. Keep this window open -
echo   backend runs while it is open. Close window = stop.
echo.
echo   ----------------------------------------------------
echo.

node bt-server.js --open-pentest

echo.
echo   Server stopped.
pause
