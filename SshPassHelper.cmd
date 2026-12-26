@echo off
REM Helper nativo somente-leitura para SSH_ASKPASS do OpenSSH do Windows.
REM Usa apenas comandos internos do cmd.exe assinado pela Microsoft (sem .exe compilado).
setlocal EnableDelayedExpansion
echo(!SN_SSH_PASS!
