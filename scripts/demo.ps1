# WebSentinel ID Demo Runner (Windows PowerShell)
# Starts API in REPLAY_MODE=1 with local memory broker + PostgreSQL, and Vite UI dev server.
$ErrorActionPreference = "Stop"

Write-Host "1. Generating evaluation dataset (210 samples)..." -ForegroundColor Cyan
node .\eval\generate_dataset.mjs

Write-Host "2. Running evaluation on test split..." -ForegroundColor Cyan
cargo run --bin eval_runner -- eval/dataset.jsonl test

Write-Host "3. Starting WebSentinel API in REPLAY_MODE=1 on http://127.0.0.1:8080..." -ForegroundColor Cyan
$env:REPLAY_MODE = "1"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd c:\berantasjudol; `$env:REPLAY_MODE='1'; cargo run --bin websentinel-api"

Write-Host "4. Starting Frontend on http://localhost:5173..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd c:\berantasjudol\web; pnpm dev"

Write-Host "Demo siap. Buka http://localhost:5173 dan login dengan akun di .env." -ForegroundColor Green
