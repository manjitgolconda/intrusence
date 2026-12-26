@echo off
setlocal
echo Stopping Intrusence backend and frontend...
taskkill /FI "WINDOWTITLE eq Intrusence Backend*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq Intrusence Frontend*" /T /F >nul 2>&1

REM Also stop any backend/frontend processes listening on ports 8000 or 5173 regardless of window title
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ports = 8000, 5173; foreach ($p in $ports) { $conns = Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue; if ($conns) { foreach ($pidVal in ($conns.OwningProcess | Sort-Object -Unique)) { Write-Host ('Stopping PID ' + $pidVal + ' on port ' + $p + '...'); Stop-Process -Id $pidVal -Force -ErrorAction SilentlyContinue } } else { Write-Host ('No process listening on port ' + $p + '.') } }"

echo Checking remaining listeners on ports 8000 and 5173...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$rem = Get-NetTCPConnection -LocalPort 8000,5173 -State Listen -ErrorAction SilentlyContinue; if ($rem) { Write-Host 'WARNING: Some processes are still listening:' ; $rem | Format-Table LocalAddress,LocalPort,OwningProcess -AutoSize } else { Write-Host 'All Intrusence servers stopped (ports 8000 and 5173 are free).' }"
endlocal
