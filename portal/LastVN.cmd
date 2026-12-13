@echo off
setlocal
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
start "" "%browser%" --user-data-dir="%LOCALAPPDATA%\LastVN\Portal" --no-first-run --no-default-browser-check --host-resolver-rules="MAP lastvn.ru 92.243.74.67" --app="https://lastvn.ru/"
