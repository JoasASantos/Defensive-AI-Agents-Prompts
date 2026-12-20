@echo off
REM Defensive AI Agents Prompts: double-click installer for Windows.
REM Runs install.ps1 with a process-scoped execution-policy bypass (no system change).
REM Usage:  install.bat                         (auto-detect agents, install everything)
REM         install.bat -Target claude -Category soc-operations
REM         install.bat -Uninstall
setlocal
set "PS=powershell"
where pwsh >nul 2>nul && set "PS=pwsh"
%PS% -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set "RC=%ERRORLEVEL%"
REM Keep the window open when launched by double-click.
echo %CMDCMDLINE% | find /i "%~0" >nul && pause
exit /b %RC%
