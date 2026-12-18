@echo off
rem TISP / DARK-TISP one-command installer (double-click or run from cmd).
rem Passes any arguments to install.ps1, e.g.:  install.cmd -With opencti -Yes
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
