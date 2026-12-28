@echo off
setlocal
cd /d "%~dp0"

where docker >nul 2>nul
if errorlevel 1 goto docker_missing

docker info >nul 2>nul
if errorlevel 1 goto docker_not_running

docker compose version >nul 2>nul
if errorlevel 1 goto compose_missing

where curl.exe >nul 2>nul
if errorlevel 1 goto curl_missing

echo Building and starting AVT. The first build may take several minutes.
docker compose -f compose.local.yml up --build -d
if errorlevel 1 goto start_failed

echo Waiting for AVT to become ready...
set /a attempts=0

:wait_ready
curl.exe -fsS --max-time 2 http://127.0.0.1:18080/healthz >nul 2>nul
if not errorlevel 1 goto ready
set /a attempts+=1
if %attempts% geq 45 goto timeout
timeout /t 2 /nobreak >nul
goto wait_ready

:ready
echo AVT is ready at http://localhost:18080
start "" "http://localhost:18080"
echo.
echo First-run setup code, if this is a new installation:
docker compose -f compose.local.yml exec -T dashboard cat /data/.setup_code
if errorlevel 1 echo No setup code is available. Sign in with your existing account.
echo.
echo AVT will keep running after this window closes.
echo Double-click stop-avt.bat when you want to stop it.
pause
exit /b 0

:docker_missing
echo Docker Desktop is not installed. Install it from https://www.docker.com/products/docker-desktop/
pause
exit /b 1

:docker_not_running
echo Docker Desktop is installed but not running. Start it, wait until it is ready, then try again.
pause
exit /b 1

:compose_missing
echo Docker Compose is unavailable. Update Docker Desktop and try again.
pause
exit /b 1

:curl_missing
echo curl.exe is required for the readiness check. Install current Windows updates, then try again.
pause
exit /b 1

:start_failed
echo AVT failed to build or start. Review the Docker error above.
pause
exit /b 1

:timeout
echo AVT did not become ready within three minutes. Recent container logs:
docker compose -f compose.local.yml logs --tail 80 dashboard
pause
exit /b 1
