@echo off
rem DARK-TISP command shim (created by install.ps1)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\dark-tisp.ps1" %*
exit /b %ERRORLEVEL%
