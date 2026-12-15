@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============ pktspy13（只补主 exe 的 IAT）============
tasklist | findstr /i "War3.exe" || (echo [X] War3.exe 没在跑 & pause & exit /b 1)
injector.exe War3.exe pktspy13.dll
echo.
powershell -NoProfile -Command "Get-Content pktspy.log -Tail 8"
echo.
echo Ctrl+C 退出跟日志
powershell -NoProfile -Command "Get-Content pktspy.log -Wait -Tail 30"
pause
