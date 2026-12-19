@echo off
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [Setup] First time running: creating .venv and installing packages...
    python -m venv .venv
    if errorlevel 1 (
        echo [Error] Failed to create .venv. Please check Python installation.
        pause
        exit /b 1
    )
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [Error] Failed to install packages from requirements.txt.
        pause
        exit /b 1
    )
)

".venv\Scripts\python.exe" sync.py %*
echo.
pause
