@echo off
setlocal
cd /d "%~dp0"

rem Auto-add standard WiX 3 install directories to PATH (WiX 3.11 installer does not add itself to PATH!)
if exist "C:\Program Files (x86)\WiX Toolset v3.11\bin\candle.exe" set "PATH=C:\Program Files (x86)\WiX Toolset v3.11\bin;%PATH%"
if exist "C:\Program Files (x86)\WiX Toolset v3.14\bin\candle.exe" set "PATH=C:\Program Files (x86)\WiX Toolset v3.14\bin;%PATH%"

where candle.exe >nul 2>nul
if errorlevel 1 goto :nowix

if not exist lib mkdir lib
del /q lib\*.jar 2>nul

copy /y ScrapHostClient_deploy.jar lib\ScrapHostClient_deploy.jar
if errorlevel 1 goto :copyfail

set /p Build=<scraphost-ver.txt
echo Packaging ScrapHost version %Build%...

if exist "ScrapHost-%Build%.msi" del /q "ScrapHost-%Build%.msi"

..\openjdk\jdk-21\bin\jpackage.exe --name ScrapHost --input lib --main-jar ScrapHostClient_deploy.jar --main-class scraphost.client.ScrapHostClientMain --type msi --win-dir-chooser --win-shortcut --win-menu --win-menu-group ScrapHost --win-upgrade-uuid 8f4e3c2a-1209-4b7d-9a6e-5c4d3e2f1098 --icon scraphost.ico --app-version %Build%
if errorlevel 1 goto :jpkgfail

copy /y "ScrapHost-%Build%.msi" "ScrapHost-latest.msi"
echo.
echo SUCCESS: Built ScrapHost-%Build%.msi and ScrapHost-latest.msi!
pause
exit /b 0

:nowix
echo ERROR: WiX 3 tools [candle.exe / light.exe] were not found on this machine.
echo Run ..\openjdk\wix311.exe to install WiX Toolset v3.11, then re-run pack-scraphost.bat.
pause
exit /b 1

:copyfail
echo ERROR: Failed copying ScrapHostClient_deploy.jar into lib\
pause
exit /b 1

:jpkgfail
echo ERROR: jpackage failed with exit code %ERRORLEVEL%
pause
exit /b 1
