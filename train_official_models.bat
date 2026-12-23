@echo off
python -m backend.ml.training_pipeline --rf-tune-max 200000 --rf-final-max 900000 --if-benign-max 400000 --n-jobs 2
pause
