@echo off
echo Installing Prerequisites for Network Tools
echo ==========================================

echo.
echo 1. Installing Python packages...
pip install pysnmp python-nmap pandas requests configparser pyasn1==0.4.8

echo.
echo 2. Installing Nmap...
echo Please run nmap-7.95-setup.exe manually to install Nmap
echo After installation, make sure to add Nmap to your system PATH

echo.
echo 3. Verifying installations...
python -c "import pysnmp, nmap, pandas, requests, configparser; print('All Python packages installed successfully')"

echo.
echo 4. Checking Nmap installation...
nmap --version

echo.
echo Installation complete!
echo If you see any errors above, please resolve them before using the Network Tools.
pause
