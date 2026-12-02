@echo off
rem Starts the WinCIS graphical launcher (asks for Administrator rights when needed).
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0WinCIS-GUI.ps1"
