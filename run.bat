@echo off
echo Запуск VPS Monster Monitor...
cd /d "%~dp0"

where python >nul 2>&1
if errorlevel 1 (
    echo Python не найден. Установи Python 3.10+
    pause
    exit /b 1
)

if not exist ".venv" (
    echo Создаю виртуальное окружение...
    python -m venv .venv
)

call .venv\Scripts\activate
pip install -q -r requirements.txt

echo.
echo  Открываю браузер...
start http://localhost:8000

python server.py
pause
