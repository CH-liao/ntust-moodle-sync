@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [Setup] First time running: creating .venv and installing packages...
    python -m venv .venv
    if errorlevel 1 (
        echo [Error] Failed to create .venv. Please check Python installation.
        pause
        exit /b 1
    )
    ".venv\Scripts\python.exe" -c "import sys; sys.exit(sys.version_info < (3, 11, 5))"
    if errorlevel 1 (
        echo [Warning] Upgrade to Python 3.11.5+ for the security-patched, hash-checked dependencies.
        ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    ) else (
        ".venv\Scripts\python.exe" -m pip install -r requirements.lock
    )
    if errorlevel 1 (
        echo [Error] Failed to install dependencies.
        pause
        exit /b 1
    )
)

:: Strictly allowlist known CLI flags instead of expanding raw %* (prevents cmd.exe argument injection, CWE-78)
set "SAFE_ARGS="
:parse_args
if "%~1"=="" goto :run_sync
if /i "%~1"=="--dry-run" (
    set "SAFE_ARGS=%SAFE_ARGS% --dry-run"
    shift
    goto :parse_args
)
if /i "%~1"=="--force" (
    set "SAFE_ARGS=%SAFE_ARGS% --force"
    shift
    goto :parse_args
)
if /i "%~1"=="--help" (
    set "SAFE_ARGS=%SAFE_ARGS% --help"
    shift
    goto :parse_args
)
if /i "%~1"=="-h" (
    set "SAFE_ARGS=%SAFE_ARGS% -h"
    shift
    goto :parse_args
)
echo [Error] Unsupported argument. Allowed flags: --dry-run, --force, -h, --help
pause
exit /b 1

:run_sync
".venv\Scripts\python.exe" sync.py%SAFE_ARGS%
echo.
pause
