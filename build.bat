@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    py -3 -m venv .venv
    if errorlevel 1 goto fail
)
".venv\Scripts\python.exe" -m pip install -r requirements-dev.txt
if errorlevel 1 goto fail
".venv\Scripts\python.exe" -m pytest -q
if errorlevel 1 goto fail
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --onefile --windowed --name WinTrace --icon "wintrace/assets/wintrace.ico" --add-data "wintrace/assets;wintrace/assets" run.py
if errorlevel 1 goto fail
".venv\Scripts\python.exe" scripts\screenshots.py
if errorlevel 1 goto fail
echo Output: dist\WinTrace.exe
pause
exit /b 0
:fail
echo Build failed.
pause
exit /b 1
