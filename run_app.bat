@echo off
title CodeGuardian AI
cd /d "%~dp0"

if not exist ".env" (
    echo.
    echo  [!] No .env file found.
    echo      1. Copy .env.example and rename the copy to .env
    echo      2. Open .env and paste your GEMINI_API_KEY
    echo.
    pause
    exit /b
)

if not exist "venv\Scripts\streamlit.exe" (
    echo First-time setup: installing packages, please wait...
    python -m venv venv
    venv\Scripts\python -m pip install -r requirements.txt
)

echo Starting CodeGuardian AI...
echo Your browser will open in a few seconds at http://localhost:8501
echo Keep this window open while using the app. Close it to stop the app.
echo.

rem Open the browser after a short delay (in the background)
start "" /min cmd /c "timeout /t 5 /nobreak >nul & start http://localhost:8501"

venv\Scripts\streamlit run app.py --server.headless true --server.port 8501
pause
