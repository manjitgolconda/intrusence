@echo off
setlocal
echo ============================================================
echo   Intrusence — Windows Setup
echo ============================================================

echo [1/5] Installing Python dependencies...
python -m pip install -r requirements.txt
if errorlevel 1 exit /b 1

echo [2/5] Installing Frontend dependencies...
pushd frontend
call npm install
if errorlevel 1 (popd & exit /b 1)
popd

echo [3/5] Ensuring .env exists...
if not exist ".env" (
    python -c "import secrets, pathlib; p = pathlib.Path('.env'); tpl = pathlib.Path('.env.example').read_text(encoding='utf-8'); p.write_text(tpl.replace('CHANGE_ME_TO_A_STRONG_RANDOM_STRING', secrets.token_urlsafe(64)), encoding='utf-8')"
    echo Created .env with generated SECRET_KEY.
)

echo [4/5] Training ML models (uses datasets\raw\*.csv if present, else synthetic lab data)...
python -m backend.scripts.train_models

echo [5/5] Seeding initial users & checking dependencies...
python -m backend.scripts.seed_demo_data
python -m backend.scripts.check_dependencies
echo ============================================================
echo   Setup complete. Run start_intrusence.bat to launch.
echo ============================================================
endlocal
