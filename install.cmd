@echo off
setlocal
"%~dp0WinLock-Setup.exe" install
exit /b %ERRORLEVEL%
