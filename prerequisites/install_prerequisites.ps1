# PowerShell script to install prerequisites for Network Tools
Write-Host "Installing Prerequisites for Network Tools" -ForegroundColor Green
Write-Host "==========================================" -ForegroundColor Green

Write-Host "`n1. Installing Python packages..." -ForegroundColor Yellow
pip install pysnmp python-nmap pandas requests configparser pyasn1==0.4.8

Write-Host "`n2. Installing Nmap..." -ForegroundColor Yellow
Write-Host "Please run nmap-7.95-setup.exe manually to install Nmap" -ForegroundColor Cyan
Write-Host "After installation, make sure to add Nmap to your system PATH" -ForegroundColor Cyan

Write-Host "`n3. Verifying installations..." -ForegroundColor Yellow
try {
    python -c "import pysnmp, nmap, pandas, requests, configparser; print('All Python packages installed successfully')"
    Write-Host "Python packages verification: SUCCESS" -ForegroundColor Green
} catch {
    Write-Host "Python packages verification: FAILED" -ForegroundColor Red
}

Write-Host "`n4. Checking Nmap installation..." -ForegroundColor Yellow
try {
    nmap --version
    Write-Host "Nmap verification: SUCCESS" -ForegroundColor Green
} catch {
    Write-Host "Nmap verification: FAILED - Please install Nmap manually" -ForegroundColor Red
}

Write-Host "`nInstallation complete!" -ForegroundColor Green
Write-Host "If you see any errors above, please resolve them before using the Network Tools." -ForegroundColor Yellow
Read-Host "Press Enter to continue"
