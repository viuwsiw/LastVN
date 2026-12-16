@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "curl=%SystemRoot%\System32\curl.exe"
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "report=%TEMP%\LastVN-access-%RANDOM%-%RANDOM%.txt"
echo LastVN - HTTPS comparison for INCY in TUN mode
echo Save any active calls first. VPN changes are manual.
echo Disconnect INCY, wait for the connection to settle, then press a key.
pause >NUL
call :run OFF
echo Connect the LastVN DE profile in INCY, wait until connected, then press a key.
pause >NUL
call :run ON
echo Report saved to "%report%"
type "%report%"
pause
exit /b 0

:run
echo Running VPN %1 ...
>>"%report%" echo VPN=%1 %DATE% %TIME%
"%ps%" -NoProfile -NonInteractive -Command "try { [Net.Dns]::GetHostAddresses('lastvn.ru') | ForEach-Object { 'DNS=' + $_.IPAddressToString } } catch { 'DNS=unavailable' }" >>"%report%"
for %%P in (443 19443) do (
  call :test %%P auto
  call :test %%P fixed4
  call :test %%P fixed6
)
"%curl%" -q --noproxy "*" -s --connect-timeout 5 --max-time 10 -o NUL -w "www HTTP=%%{http_code} TLS=%%{time_appconnect} curl=%%{exitcode}\n" https://www.lastvn.ru/ >>"%report%"
exit /b 0

:test
set "origin=https://lastvn.ru:%1"
if "%1"=="443" set "origin=https://lastvn.ru"
set "flags="
if "%2"=="fixed4" set "flags=-4 --resolve lastvn.ru:%1:83.141.87.71"
if "%2"=="fixed6" set "flags=-6 --resolve lastvn.ru:%1:[2a0b:4140:4009::2]"
set "opts=--connect-timeout 5 --max-time 10 -s"
"%curl%" -q --noproxy "*" %opts% %flags% -o NUL -w "%1 %2 HTTP=%%{http_code} IP=%%{remote_ip} DNS=%%{time_namelookup} TCP=%%{time_connect} TLS=%%{time_appconnect} TOTAL=%%{time_total} bytes=%%{size_download} curl=%%{exitcode}\n" "%origin%/" >>"%report%"
if errorlevel 1 exit /b 0
"%curl%" -q --noproxy "*" %opts% %flags% -H "Origin: %origin%" -H "Content-Type: application/json" -d "{\"op\":\"status\",\"detail\":\"auth\"}" -w "\nHTTP=%%{http_code} curl=%%{exitcode}" "%origin%/account/" | "%ps%" -NoProfile -NonInteractive -Command "$lines=@($input); $state='invalid'; if ($lines.Count -gt 1) { try { $s=($lines[0..($lines.Count-2)] -join ' ' | ConvertFrom-Json -ErrorAction Stop); if ($s.auth -is [bool]) {$state=$s.auth} } catch {} }; $code='no response'; if ($lines.Count -and $lines[-1] -match '^HTTP=[0-9]{3} curl=[0-9]+$') {$code=$lines[-1]}; '  API '+$code+' AUTH='+$state" >>"%report%"
exit /b 0
