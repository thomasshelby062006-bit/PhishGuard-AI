@echo off
:: Quick test — run this AFTER START-LOCALHOST.bat is running
title PhishGuard AI — Server Test
echo.
echo  Testing if server is running at http://localhost:3000...
echo.
powershell -NoProfile -Command "try { $r = Invoke-WebRequest 'http://localhost:3000/' -UseBasicParsing -TimeoutSec 5; Write-Host '  [OK] Server is RUNNING! Status: ' $r.StatusCode -ForegroundColor Green; Write-Host '  Open your browser: http://localhost:3000' -ForegroundColor Cyan } catch { Write-Host '  [FAIL] Server not running. Start START-LOCALHOST.bat first!' -ForegroundColor Red }"
echo.
pause
