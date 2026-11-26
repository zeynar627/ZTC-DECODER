@echo off
echo ZTC is available at http://localhost:8080/ (press Ctrl+C to stop).
py -3 -m http.server 8080 --bind 127.0.0.1 --directory "%~dp0web\www"
