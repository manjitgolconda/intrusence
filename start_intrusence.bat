@echo off
setlocal
echo ============================================================
echo   Starting Intrusence SOC Platform (v3.0-cicids2017)
echo ============================================================
echo [1/3] Checking dependencies (models are NOT retrained on startup)...
python -m backend.scripts.check_dependencies
echo [2/3] Validating active ML model artifacts...
python -m backend.scripts.validate_models
if errorlevel 1 (
    echo WARNING: Validated ML model unavailable. Live capture will run safely with ML DETECTION UNAVAILABLE.
)
echo [3/3] Starting FastAPI backend and Vite frontend...
start "Intrusence Backend" cmd /k "python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"
timeout /t 3 /nobreak >nul
start "Intrusence Frontend" cmd /k "cd frontend && npm run dev"
timeout /t 3 /nobreak >nul
start "" "http://localhost:5173"
echo Intrusence launched. Use stop_intrusence.bat to stop servers.
endlocal
