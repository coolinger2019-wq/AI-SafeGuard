@echo off
rem Open remote node console (SSH tunnel + browser). Pass -gui for the egui remote console.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0asg-remote.ps1" %*
