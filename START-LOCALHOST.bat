@echo off
title PhishGuard AI — Localhost Server
color 0B
cls

echo.
echo  =========================================================
echo    PhishGuard AI ^| Offline Localhost Server
echo    Powered by Windows PowerShell ^| No install needed
echo  =========================================================
echo.
echo  [..] Starting server at http://localhost:3000
echo.
echo  Your browser will open automatically.
echo  Keep this window OPEN while using the app.
echo  Close this window to STOP the server.
echo.
echo  =========================================================
echo.

:: Change to the folder where this bat file lives
cd /d "%~dp0"

:: Check if the HTML file exists
if not exist "PhishGuard-AI.html" (
    echo.
    echo  [ERROR] PhishGuard-AI.html not found in this folder!
    echo.
    echo  Make sure these 3 files are in the SAME folder:
    echo    - PhishGuard-AI.html
    echo    - PhishGuard-Server.ps1
    echo    - START-LOCALHOST.bat
    echo.
    pause
    exit /b 1
)

:: Run the PowerShell server with error bypass
PowerShell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass ^
    -File "%~dp0PhishGuard-Server.ps1"

:: If we get here, something went wrong
if exist "server-error.log" (
    echo.
    echo  =========================================================
    echo  [ERROR] Server stopped. Error log:
    echo  =========================================================
    type "server-error.log"
    echo.
    echo  FIX: Right-click this file and "Run as Administrator"
    echo  =========================================================
)

echo.
pause
