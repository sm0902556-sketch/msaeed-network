@echo off
rem Owner copy (M saeed): no activation needed + subscriptions page
cd /d "%~dp0"
if not exist data mkdir data
echo owner> data\owner.flag
call start-windows.bat
