@echo off
setlocal
uv run "%~dp0extract.py" %*
set "EXTRACT_EXIT_CODE=%ERRORLEVEL%"
exit /b %EXTRACT_EXIT_CODE%
