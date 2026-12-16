@echo off
setlocal EnableExtensions DisableDelayedExpansion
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
set "curl=%SystemRoot%\System32\curl.exe"
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
for %%P in (19443 443) do (
  call :probe %%P IPv4
  if not errorlevel 1 goto launch
)
for %%P in (19443 443) do (
  call :probe %%P DNS
  if not errorlevel 1 goto launch
)
echo No verified portal response on either HTTPS port.
pause
exit /b 1

:probe
set "origin=https://lastvn.ru:%1"
if "%1"=="443" set "origin=https://lastvn.ru"
set "mode=%2"
set "resolve="
set "mapping="
if "%2"=="IPv4" (
  set "resolve=-4 --resolve lastvn.ru:%1:83.141.87.71"
  set "mapping=--host-resolver-rules=MAP lastvn.ru 83.141.87.71"
)
echo Checking %origin% via %mode%
set "opts=-q --noproxy * --connect-timeout 4 --max-time 8 -fsS %resolve%"
"%curl%" %opts% -o NUL -w "%%{http_code}\n" "%origin%/" | "%SystemRoot%\System32\findstr.exe" /x "200" >NUL
if errorlevel 1 exit /b 1
"%curl%" %opts% -H "Origin: %origin%" -H "Content-Type: application/json" -d "{\"op\":\"status\",\"detail\":\"auth\"}" "%origin%/account/" | "%ps%" -NoProfile -NonInteractive -Command "try { $s = ($input | Out-String | ConvertFrom-Json -ErrorAction Stop); if ($s.auth -is [bool] -and $s.auth) {exit 0} } catch {}; exit 1"
exit /b %errorlevel%

:launch
set "profile=%LOCALAPPDATA%\LastVN\Portal-%mode%"
if defined mapping (
  start "" "%browser%" --user-data-dir="%profile%" --no-first-run --no-default-browser-check --disable-quic "%mapping%" --app="%origin%/"
) else (
  start "" "%browser%" --user-data-dir="%profile%" --no-first-run --no-default-browser-check --disable-quic --app="%origin%/"
)
