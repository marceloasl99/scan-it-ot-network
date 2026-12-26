@echo off
REM ============================================================
REM  scan-it-ot-network - IT/OT Read-Only Network Collector
REM  Usa exclusivamente binarios nativos assinados pela Microsoft
REM  (powershell.exe + ssh.exe + cmd.exe), sem compilar .exe.
REM ============================================================
cd /d "%~dp0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Collect-Network.ps1"
echo.
pause
