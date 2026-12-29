@echo off
setlocal
set "PYTHON=C:\EDR_LAB\Inference\.venv\Scripts\python.exe"
if not exist "%PYTHON%" (
    echo [HOLD] Python executable missing at "%PYTHON%".
    exit /b 2
)
"%PYTHON%" -I -B "%~dp0Run.py" %*
exit /b %errorlevel%
