@echo off
rem Share the dashboard on the internet, with a password, through a Cloudflare Tunnel.
rem The app keeps running on this laptop, so live capture and the Wi-Fi list work.
rem The link works only while this window is open.
cd /d "%~dp0"
set PORT=5050

rem Find cloudflared, or download it once from Cloudflare's official GitHub page.
set "CF=%LOCALAPPDATA%\cloudflared\cloudflared.exe"
where cloudflared >nul 2>&1 && set "CF=cloudflared"
if "%CF%"=="cloudflared" goto have_cf
if exist "%CF%" goto have_cf
echo Downloading cloudflared from Cloudflare (about 60 MB, only the first time)...
powershell -NoProfile -Command "$ProgressPreference='SilentlyContinue'; New-Item -ItemType Directory -Force (Split-Path $env:CF) | Out-Null; Invoke-WebRequest -UseBasicParsing 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe' -OutFile $env:CF; if ((Get-AuthenticodeSignature $env:CF).Status -ne 'Valid') { Remove-Item $env:CF; exit 1 }"
if errorlevel 1 (
  echo Could not download cloudflared, or its signature was not valid. Check the internet connection and try again.
  pause
  exit /b
)
:have_cf

netstat -ano | findstr /r /c:":%PORT% .*LISTENING" >nul
if %errorlevel% equ 0 (
  echo Something is already using port %PORT%. Close the other copy of the app first.
  pause
  exit /b
)

set NIDS_PASSWORD=
set /p NIDS_PASSWORD=Choose a password for the dashboard: 
if "%NIDS_PASSWORD%"=="" (
  echo A password is needed, because anyone with the link could open the dashboard.
  pause
  exit /b
)

if exist venv\Scripts\activate.bat call venv\Scripts\activate.bat
start "NIDS app (close to stop)" cmd /k python app.py

echo.
echo Starting the tunnel. In the lines below, look for a link like
echo     https://something-something.trycloudflare.com
echo Share that link. Username: anything. Password: the one you just chose.
echo To stop sharing, close this window and the "NIDS app" window.
echo.
"%CF%" tunnel --no-autoupdate --url http://127.0.0.1:%PORT%
