@echo off
REM ==============================================================================
REM SupplyShield - Demo Reset Script (Windows Batch)
REM ==============================================================================
REM Usage:
REM   scripts\demo_reset.bat
REM
REM Description:
REM   Backs up the existing SQLite scan history database, reinitializes a clean
REM   database schema, and verifies service readiness for a clean live demo.
REM ==============================================================================

setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "REPO_ROOT=%SCRIPT_DIR%.."
set "DB_PATH=%REPO_ROOT%\backend\supplyshield_audit.db"

REM Generate timestamp string (YYYYMMDD_HHMMSS)
for /f "tokens=2 delims==" %%I in ('wmic os get localdatetime /value') do set datetime=%%I
set "TIMESTAMP=%datetime:~0,8%_%datetime:~8,6%"

echo ==========================================================
echo  SupplyShield - Live Demo Environment Reset (Windows)
echo ==========================================================

if exist "%DB_PATH%" (
    set "BACKUP_PATH=%DB_PATH%.bak.%TIMESTAMP%"
    echo [+] Backing up existing audit database:
    echo     Source: %DB_PATH%
    echo     Backup: !BACKUP_PATH!
    copy /Y "%DB_PATH%" "!BACKUP_PATH!" >nul
    del /F /Q "%DB_PATH%"
    echo     [v] Old database backed up and cleared.
) else (
    echo [i] No existing database found at %DB_PATH%. A new one will be created.
)

echo [+] Re-initializing clean SQLite audit schema...
python -c "import sys; sys.path.insert(0, r'%REPO_ROOT%'); from backend.database import init_db; init_db()"
if %errorlevel% neq 0 (
    echo [X] Failed to initialize SQLite database. Check your Python environment.
    exit /b %errorlevel%
)
echo     [v] Schema initialized successfully.

echo ----------------------------------------------------------
echo [v] Demo reset complete! The Scan History ledger is now fresh.
echo.
echo To launch the live demo server, run:
echo   python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
echo Then navigate to:
echo   http://127.0.0.1:8000/dashboard
echo ==========================================================
