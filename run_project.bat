@echo off
echo CyberPulse Projesi Baslatiliyor...
echo.
echo [1/2] Python Analiz Motoru Kontrol Ediliyor...
py cyberpulse_engine.py test_report_tr.txt > nul
if %errorlevel% neq 0 (
    echo Python motoru calisirken bir hata olustu.
) else (
    echo Python motoru HAZIR.
)

echo [2/2] Frontend Sunucusu Baslatiliyor...
echo Dashboard'a ulasmak icin: http://localhost:8500
npx http-server -p 8500
pause
