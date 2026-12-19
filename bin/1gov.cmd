@echo off
setlocal
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8
set "SCRIPT_DIR=%~dp0"
where python3 >nul 2>nul
if %errorlevel%==0 (
  python3 "%SCRIPT_DIR%1gov" %*
  exit /b %errorlevel%
)
python "%SCRIPT_DIR%1gov" %*
exit /b %errorlevel%
