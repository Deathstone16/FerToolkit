@echo off
rem Abre el menu de Fer Toolkit sin depender de la politica de ejecucion. Usa PowerShell 7 si esta instalado.
title Fer Toolkit
where pwsh >nul 2>&1
if %errorlevel%==0 (set "QPS=pwsh") else (set "QPS=powershell")
%QPS% -NoProfile -ExecutionPolicy Bypass -Command "Import-Module '%~dp0FerToolkit.psd1' -Force; Start-FerToolkit"
if errorlevel 1 pause
