@echo off
setlocal
echo LastVN - Windows DNS
powershell.exe -NoProfile -Command "[Net.Dns]::GetHostAddresses('lastvn.ru') | ForEach-Object { $_.IPAddressToString }"
for %%P in (443 19443) do (
 echo HTTPS port %%P
 call :check %%P auto
 call :check %%P DNS4 -4
 call :check %%P fixed4 -4 --resolve lastvn.ru:%%P:83.141.87.71
 call :check %%P DNS6 -6
 call :check %%P fixed6 -6 --resolve lastvn.ru:%%P:[2a0b:4140:4009::2]
)
echo HTTPS www.lastvn.ru
curl.exe -q --noproxy "*" -sS --connect-timeout 4 --max-time 8 -o NUL -w "HTTP=%%{http_code} IP=%%{remote_ip} redirect=%%{redirect_url}\n" https://www.lastvn.ru/
pause
exit /b
:check
echo %2
curl.exe -q %3 %4 %5 --noproxy "*" -sS --connect-timeout 4 --max-time 8 -o NUL -w "HTTP=%%{http_code} IP=%%{remote_ip} DNS=%%{time_namelookup} TLS=%%{time_appconnect} total=%%{time_total} redirect=%%{redirect_url}\n" https://lastvn.ru:%1/
exit /b
