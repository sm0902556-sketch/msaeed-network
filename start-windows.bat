@echo off
title M saeed Network - 01123840671
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo  Please install Node.js LTS first: https://nodejs.org
  start https://nodejs.org
  pause
  exit /b
)
echo.
echo  ===== M saeed Network =====
echo  PC:     http://localhost:8080
echo  Phone:  http://PC-IP:8080
echo  First login: admin / admin
echo.
:loop
call npm install --omit=dev --no-audit --no-fund >nul 2>nul
node server.js
echo  Restarting in 3 seconds...
timeout /t 3 /nobreak >nul
goto loop
