@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "browser="
for %%B in ("%ProgramFiles%\Google\Chrome\Application\chrome.exe" "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" "%ProgramFiles%\Google\Chrome Beta\Application\chrome.exe" "%LOCALAPPDATA%\Google\Chrome Beta\Application\chrome.exe") do if exist "%%~B" set "browser=%%~B"
for %%P in (19443 443) do (
    call :test %%P DNS
    if not errorlevel 1 goto open
    call :test %%P IPv4
    if not errorlevel 1 goto open
)
echo No responding web route. Keep these timing results.
pause
exit /b 1

:test
set "port=%1"
set "mode=%2"
set "origin=https://lastvn.ru:%port%"
if "%port%"=="443" set "origin=https://lastvn.ru"
set "resolve="
if "%mode%"=="IPv4" set "resolve=-4 --resolve lastvn.ru:%port%:83.141.87.71"
echo %port% %mode%
set "opts=--silent --fail --noproxy * --connect-timeout 6 --max-time 12 --output NUL"
curl.exe -q %opts% %resolve% -w "page TCP=%%{time_connect} TLS=%%{time_appconnect} HTTP=%%{http_code} bytes=%%{size_download} curl=%%{exitcode}\n" "%origin%/"
if errorlevel 1 exit /b 1
curl.exe -q %opts% %resolve% -w "API HTTP=%%{http_code} curl=%%{exitcode}\n" -H "Origin: %origin%" -H "Content-Type: application/json" -d "{\"op\":\"status\",\"detail\":\"auth\"}" "%origin%/account/"
exit /b %errorlevel%

:open
echo Opening %origin%/ via %mode%
if not defined browser goto fallback
set "profile=%TEMP%\LastVN-test-%RANDOM%-%RANDOM%"
mkdir "%profile%" || goto fallback
if "%mode%"=="IPv4" (
    start "" "%browser%" --user-data-dir="%profile%" --no-first-run --disable-quic --incognito --host-resolver-rules="MAP lastvn.ru 83.141.87.71" "%origin%/"
) else (
    start "" "%browser%" --user-data-dir="%profile%" --no-first-run --disable-quic --incognito "%origin%/"
)
echo Temporary profile stays in %profile%
pause
exit /b 0

:fallback
echo No isolated browser available. Try %origin%/ manually.
pause
exit /b 0
