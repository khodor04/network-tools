# Prerequisites for Network Tools

This folder contains all the necessary tools and dependencies required for the Network Tools to function properly.

## Required Tools

### 1. Nmap (Network Mapper)
- **File**: `nmap-7.95-setup.exe`
- **Purpose**: Network scanning, port discovery, and service detection
- **Installation**: Run the executable and follow the installation wizard
- **Usage**: Used by the Switch IP Scanner for enhanced network discovery

### 2. Python Dependencies
The following Python packages are required and will be installed automatically:
- `pysnmp` - SNMP protocol implementation
- `python-nmap` - Python interface for nmap
- `pandas` - Data manipulation and analysis
- `requests` - HTTP library for web requests
- `configparser` - Configuration file parsing
- `pyasn1` - ASN.1 library (version 0.4.8 for pysnmp compatibility)

## Installation Instructions

### For Windows:
1. Install Nmap by running `nmap-7.95-setup.exe`
2. Ensure Python 3.11+ is installed
3. Install Python dependencies using pip:
   ```bash
   pip install pysnmp python-nmap pandas requests configparser pyasn1==0.4.8
   ```

### For Linux:
1. Install nmap using package manager:
   ```bash
   sudo apt install nmap  # Debian/Ubuntu
   sudo yum install nmap  # Red Hat/CentOS
   ```
2. Install Python dependencies:
   ```bash
   pip3 install pysnmp python-nmap pandas requests configparser pyasn1==0.4.8
   ```

### For macOS:
1. Install nmap using Homebrew:
   ```bash
   brew install nmap
   ```
2. Install Python dependencies:
   ```bash
   pip3 install pysnmp python-nmap pandas requests configparser pyasn1==0.4.8
   ```

## Verification

After installation, verify that all tools are working:

1. **Check Nmap**:
   ```bash
   nmap --version
   ```

2. **Check Python packages**:
   ```bash
   python -c "import pysnmp, nmap, pandas, requests, configparser; print('All packages installed successfully')"
   ```

## Troubleshooting

### Common Issues:
1. **SNMP not working**: Ensure `pyasn1==0.4.8` is installed (not a newer version)
2. **Nmap not found**: Add nmap installation directory to your system PATH
3. **Permission errors**: Run as administrator on Windows or use sudo on Linux/macOS

### Network Requirements:
- SNMP community string access to network devices
- Network connectivity to target IP ranges
- Firewall rules allowing SNMP (UDP 161) and ICMP traffic
