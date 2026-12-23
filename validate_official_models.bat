@echo off
python -m backend.ml.feature_validator
python -m backend.scripts.validate_models
pause
