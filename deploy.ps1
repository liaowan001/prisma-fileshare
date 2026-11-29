# Deploy fileshare to Prisma Compute. Token stays on this machine only.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$env:PRISMA_WORKSPACE_ID = Read-Host "Prisma Workspace ID"
$secure = Read-Host "New Prisma service token (input hidden)" -AsSecureString
$env:PRISMA_SERVICE_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
  [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))

Write-Host "Installing dependencies..."
npm install
Write-Host "Building..."
npm run build
Write-Host "Deploying to Prisma Compute (region ap-southeast-1)..."
npx prisma deploy

Remove-Item Env:PRISMA_SERVICE_TOKEN -ErrorAction SilentlyContinue
Write-Host "Done. The URL printed above is your live app."
Pause
