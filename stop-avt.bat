@echo off
setlocal
cd /d "%~dp0"

where docker >nul 2>nul
if errorlevel 1 (
  echo Docker Desktop is not installed or is not on PATH.
  pause
  exit /b 1
)

docker compose -f compose.local.yml down
if errorlevel 1 (
  echo Could not stop AVT. Make sure Docker Desktop is running.
  pause
  exit /b 1
)

echo AVT stopped. Its data remains in Docker's volume.
pause
exit /b 0
