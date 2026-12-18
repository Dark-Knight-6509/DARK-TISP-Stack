@echo off
rem DARK-TISP launcher for cmd.exe / double-click. No arguments = full setup.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0dark-tisp.ps1" %*
exit /b %ERRORLEVEL%
