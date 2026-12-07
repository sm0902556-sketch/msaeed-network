@echo off
chcp 65001 >nul
title M saeed Core - المبرمج محمد سعيد 01123840671
cd /d "%~dp0"
where node >nul 2>nul || (echo لازم تسطب Node.js من nodejs.org الأول & pause & exit /b)
if not exist node_modules call npm install --omit=dev
:loop
set MSC_LAUNCHER=1
node server.js
if %errorlevel%==3 exit /b
timeout /t 3 >nul
goto loop
