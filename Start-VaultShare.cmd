@echo off
cd /d "%~dp0"
docker info >nul 2>&1 || docker desktop start --timeout 120 || goto fail
docker compose up -d --no-build --wait || goto fail
node scripts/open-local.cjs || goto fail
exit /b 0
:fail
echo VaultShare could not start. Check the error above.
pause
exit /b 1
