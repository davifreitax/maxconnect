@echo off
REM MaxConnect - inicializacao no Windows. Execute como Administrador para ver as conexoes de todos os processos.
cd /d "%~dp0"
if not exist .venv (
  echo Criando ambiente Python...
  python -m venv .venv || (echo Instale o Python 3.10+ em python.org & pause & exit /b 1)
  .venv\Scripts\pip install -r requirements.txt
)
if not exist config.yaml copy config.example.yaml config.yaml >nul
start "" http://localhost:8650
.venv\Scripts\python run.py
pause
