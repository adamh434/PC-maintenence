@echo off
cd /d "%~dp0"
echo Checking for Flask...
python -m pip show flask >nul 2>&1
if errorlevel 1 (
    echo Installing Flask...
    python -m pip install -r requirements.txt
)
echo.
echo Starting PC Maintenance Dashboard...
echo.
python app.py

echo.
echo The server stopped or failed to start. If you saw an error above,
echo that's the reason. Search that error message, or ask for help with it.
pause
