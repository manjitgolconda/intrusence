@echo off
python -m pytest -v --tb=short
if errorlevel 1 exit /b 1
pushd frontend
call npm run build
popd
pause
