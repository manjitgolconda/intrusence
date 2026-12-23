@echo off
python -m backend.scripts.check_dependencies
python -m backend.scripts.validate_models
python -c "import psutil, os; vm=psutil.virtual_memory(); print('CPU cores:', os.cpu_count(), '| RAM avail GB:', round(vm.available/1e9,2), '| RAM total GB:', round(vm.total/1e9,2))"
pause
