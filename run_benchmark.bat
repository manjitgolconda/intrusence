@echo off
set PRESET=%1
if "%PRESET%"=="" set PRESET=5m
python -m backend.scripts.run_benchmark --preset %PRESET% --interface "Ethernet 3"
pause
