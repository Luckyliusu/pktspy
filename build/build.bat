@echo off
setlocal
cd /d "%~dp0"
set "DLL=%~1"
if "%DLL%"=="" set "DLL=pktspy.dll"
set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
if not exist "%VCVARS%" (
  echo [X] vcvarsall.bat not found, edit VCVARS
  goto :eof
)
call "%VCVARS%" x86 >nul
echo === build %DLL% ===
cl /nologo /LD /MT /O2 /EHsc /utf-8 /D_USRDLL pktspy.cpp /link /DLL /OUT:%DLL% /MACHINE:X86 ws2_32.lib
if errorlevel 1 goto :fail
echo === build injector.exe ===
cl /nologo /MT /O2 /utf-8 injector.cpp /link /OUT:injector.exe /MACHINE:X86
if errorlevel 1 goto :fail
echo === build test_client.exe ===
cl /nologo /MT /O2 /utf-8 test_client.cpp /link /OUT:test_client.exe /MACHINE:X86 ws2_32.lib
if errorlevel 1 goto :fail
del /q *.obj 2>nul
echo.
echo [OK] outputs: %DLL% injector.exe test_client.exe
dir /b %DLL% injector.exe test_client.exe
goto :eof
:fail
echo [X] build failed
