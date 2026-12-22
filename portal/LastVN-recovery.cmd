@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "chosen="
set "browser="
for %%B in ("Google\Chrome Beta\Application\chrome.exe" "Google\Chrome\Application\chrome.exe" "Microsoft\Edge\Application\msedge.exe") do (
  for %%D in ("%ProgramFiles%" "%ProgramFiles(x86)%" "%LOCALAPPDATA%") do (
    if not defined browser if exist "%%~D\%%~B" set "browser=%%~D\%%~B"
  )
)
if not defined browser (
  echo Chrome or Edge is required.
  pause
  exit /b 1
)
for %%P in (443 19443) do (
  call :probe %%P IPv4 --resolve lastvn.ru:%%P:83.141.87.71
  if defined chosen goto launch
)
for %%P in (443 19443) do (
  call :probe %%P DNS
  if defined chosen goto launch
)
echo No verified HTTPS response. Share only the curl error numbers and HTTP codes.
pause
exit /b 1

:probe
echo Testing lastvn.ru %1 %2
"%SystemRoot%\System32\curl.exe" -q --noproxy "*" -sS --connect-timeout 4 --max-time 9 %3 %4 -o NUL -w "HTTP=%%{http_code}\n" "https://lastvn.ru:%1/" | "%SystemRoot%\System32\findstr.exe" /x "HTTP=200"
if errorlevel 1 exit /b 1
set "chosen=%1"
set "mode=%2"
exit /b 0

:launch
echo Opening lastvn.ru %chosen% %mode%
set "profile=%LOCALAPPDATA%\LastVN\Recovery-%mode%"
if "%mode%"=="IPv4" (
  start "" "%browser%" --user-data-dir="%profile%" --no-first-run --no-default-browser-check --host-resolver-rules="MAP lastvn.ru 83.141.87.71" --app="https://lastvn.ru:%chosen%/"
) else (
  start "" "%browser%" --user-data-dir="%profile%" --no-first-run --no-default-browser-check --app="https://lastvn.ru:%chosen%/"
)
exit /b 0
