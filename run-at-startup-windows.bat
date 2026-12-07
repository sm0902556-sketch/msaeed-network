@echo off
rem Run M saeed Network automatically when Windows starts
set "S=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\M saeed Network.bat"
echo @echo off> "%S%"
echo cd /d "%~dp0">> "%S%"
echo start "M saeed Network" /min cmd /c start-windows.bat>> "%S%"
echo  Done. M saeed Network will start with Windows.
pause
