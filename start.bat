@echo off
rem Document Wallet - double-click to start on Windows (testing mode)
chcp 65001 >nul
cd /d "%~dp0"

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY (
  echo Python 3 was not found. Install it from https://www.python.org/downloads/
  echo During installation, tick "Add python.exe to PATH", then try again.
  pause
  exit /b 1
)

echo Starting Document Wallet in testing mode...
echo To stop the server: press Ctrl+C or close this window.
echo.

rem Open the browser after 2 seconds so the server is ready
start "" cmd /c "timeout /t 2 /nobreak >nul & start http://localhost:8083"

%PY% server.py --dev
pause
