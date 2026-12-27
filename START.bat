@echo off
cd /d "%~dp0"
title PocketLedger Pro
where py >nul 2>nul
if %errorlevel% equ 0 (
  set "PYTHON=py -3"
) else (
  set "PYTHON=python"
)
if not exist ".venv\Scripts\python.exe" (
  %PYTHON% -m venv .venv
  if errorlevel 1 goto error
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto error
echo.
echo Open in browser: http://127.0.0.1:8085
echo Keep this window open while using the app.
set "LEDGER_OPEN_BROWSER=1"
".venv\Scripts\python.exe" app.py
if errorlevel 1 goto error
pause
exit /b 0
:error
echo Setup failed. Ensure Python 3.10+ and internet are available.
pause
exit /b 1
