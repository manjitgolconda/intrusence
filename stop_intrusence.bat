@echo off
echo Stopping Intrusence backend and frontend windows...
taskkill /FI "WINDOWTITLE eq Intrusence Backend*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq Intrusence Frontend*" /T /F >nul 2>&1
echo Done.
