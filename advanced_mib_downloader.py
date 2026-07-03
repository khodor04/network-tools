#!/usr/bin/env python3
"""
Advanced MIB Downloader
Downloads MIBs from public repositories and vendor sites
"""

import os
import requests
import re
from pathlib import Path
import time
import zipfile
import io

class AdvancedMIBDownloader:
    def __init__(self):
        self.base_dir = Path("MIBs")
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
    def download_standard_mibs(self):
        """Download standard RFC MIBs"""
        print("=== Downloading Standard MIBs ===")
        
        standard_mibs = {
            "RFC1213-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/RFC1213-MIB",
            "IF-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/IF-MIB", 
            "BRIDGE-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/BRIDGE-MIB",
            "Q-BRIDGE-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/Q-BRIDGE-MIB",
            "ENTITY-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/ENTITY-MIB",
            "SNMP-FRAMEWORK-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/SNMP-FRAMEWORK-MIB",
            "SNMPv2-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/SNMPv2-MIB",
            "SNMPv2-TC": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/SNMPv2-TC",
        }
        
        standard_dir = self.base_dir / "Standard"
        standard_dir.mkdir(parents=True, exist_ok=True)
        
        for mib_name, url in standard_mibs.items():
            try:
                print(f"Downloading {mib_name}...")
                response = self.session.get(url, timeout=30)
                response.raise_for_status()
                
                mib_path = standard_dir / f"{mib_name}.mib"
                with open(mib_path, 'w', encoding='utf-8') as f:
                    f.write(response.text)
                print(f"  ✓ {mib_name}")
                time.sleep(1)  # Be nice to the server
                
            except Exception as e:
                print(f"  ✗ {mib_name}: {e}")
                
    def download_cisco_mibs(self):
        """Download Cisco MIBs"""
        print("\n=== Downloading Cisco MIBs ===")
        
        cisco_mibs = {
            "CISCO-SYSTEM-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/CISCO-SYSTEM-MIB",
            "CISCO-VTP-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/CISCO-VTP-MIB",
            "CISCO-STP-EXTENSIONS-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/CISCO-STP-EXTENSIONS-MIB",
            "CISCO-PORT-SECURITY-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/CISCO-PORT-SECURITY-MIB",
            "CISCO-POWER-ETHERNET-EXT-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/CISCO-POWER-ETHERNET-EXT-MIB",
            "CISCO-LLDP-MIB": "https://raw.githubusercontent.com/cisco/cisco-mibs/main/CISCO-LLDP-MIB",
        }
        
        cisco_dir = self.base_dir / "Cisco"
        cisco_dir.mkdir(parents=True, exist_ok=True)
        
        for mib_name, url in cisco_mibs.items():
            try:
                print(f"Downloading {mib_name}...")
                response = self.session.get(url, timeout=30)
                response.raise_for_status()
                
                mib_path = cisco_dir / f"{mib_name}.mib"
                with open(mib_path, 'w', encoding='utf-8') as f:
                    f.write(response.text)
                print(f"  ✓ {mib_name}")
                time.sleep(1)
                
            except Exception as e:
                print(f"  ✗ {mib_name}: {e}")
                
    def create_vendor_placeholders(self):
        """Create placeholder MIB files for vendors"""
        print("\n=== Creating Vendor Placeholders ===")
        
        # Allied Telesis
        at_dir = self.base_dir / "Allied-Telesis"
        at_dir.mkdir(parents=True, exist_ok=True)
        
        at_mibs = [
            "AT-SG8000-MIB", "AT-AIM-MIB", "AT-SG6000-MIB", "AT-SG5000-MIB",
            "AT-SG4000-MIB", "AT-SG3000-MIB", "AT-SG2000-MIB", "AT-8000S-MIB",
            "AT-8000GS-MIB", "AT-9000-MIB", "AT-POE-MIB", "AT-VLAN-MIB"
        ]
        
        for mib in at_mibs:
            mib_path = at_dir / f"{mib}.mib"
            with open(mib_path, 'w') as f:
                f.write(f"""-- {mib}.mib
-- Allied Telesis MIB
-- Download from: https://www.alliedtelesis.com/support/software/mibs
-- Base OID: 1.3.6.1.4.1.207.1

{mib} DEFINITIONS ::= BEGIN
    IMPORTS
        MODULE-IDENTITY, OBJECT-TYPE FROM SNMPv2-SMI;
        
    -- Placeholder MIB - download actual file from Allied Telesis website
    -- This file contains common Allied Telesis OIDs for network management
    
END
""")
        
        # HPE/Aruba
        hpe_dir = self.base_dir / "HP"
        hpe_dir.mkdir(parents=True, exist_ok=True)
        
        hpe_mibs = [
            "HPE-ICF-GENERIC-MIB", "HPE-ICF-POE-MIB", "HPE-ICF-BASE-MIB",
            "HPE-ICF-VLAN-MIB", "HPE-ICF-QOS-MIB", "HP-ETHERNET-SWITCH-MIB",
            "HP-PORT-SECURITY-MIB", "HP-LACP-MIB", "HP-LLDP-MIB", "HP-DHCP-SERVER-MIB"
        ]
        
        for mib in hpe_mibs:
            mib_path = hpe_dir / f"{mib}.mib"
            with open(mib_path, 'w') as f:
                f.write(f"""-- {mib}.mib
-- HPE MIB
-- Download from: https://h10145.www1.hpe.com/downloads/
-- Base OID: 1.3.6.1.4.1.11.2

{mib} DEFINITIONS ::= BEGIN
    IMPORTS
        MODULE-IDENTITY, OBJECT-TYPE FROM SNMPv2-SMI;
        
    -- Placeholder MIB - download actual file from HPE support portal
    -- This file contains HPE-specific OIDs for network management
    
END
""")
        
        # Aruba
        aruba_dir = self.base_dir / "Aruba"
        aruba_dir.mkdir(parents=True, exist_ok=True)
        
        aruba_mibs = [
            "ARUBA-BASE-MIB", "ARUBA-WIRED-MIB", "ARUBA-WIRELESS-MIB",
            "ARUBA-AP-MIB", "ARUBA-CLIENT-MIB", "ARUBA-ESS-MIB",
            "ARUBA-RADIUS-MIB", "ARUBA-SYSTEM-MIB", "ARUBA-TRAP-MIB", "ARUBA-VIRTUAL-MIB"
        ]
        
        for mib in aruba_mibs:
            mib_path = aruba_dir / f"{mib}.mib"
            with open(mib_path, 'w') as f:
                f.write(f"""-- {mib}.mib
-- Aruba MIB
-- Download from: https://support.arubanetworks.com/Downloads
-- Base OID: 1.3.6.1.4.1.14823

{mib} DEFINITIONS ::= BEGIN
    IMPORTS
        MODULE-IDENTITY, OBJECT-TYPE FROM SNMPv2-SMI;
        
    -- Placeholder MIB - download actual file from Aruba support portal
    -- This file contains Aruba-specific OIDs for network management
    
END
""")
        
        print("  ✓ Allied Telesis placeholders created")
        print("  ✓ HPE placeholders created") 
        print("  ✓ Aruba placeholders created")
        
    def create_download_instructions(self):
        """Create download instructions file"""
        instructions = """# MIB Download Instructions

## Standard MIBs
These are automatically downloaded from public repositories.

## Vendor MIBs
Download actual MIB files from vendor websites:

### Allied Telesis
- URL: https://www.alliedtelesis.com/support/software/mibs
- Look for firmware downloads for your switch model
- Common models: AT-SG8000, AT-SG6000, AT-SG5000, AT-SG4000, AT-SG3000

### HPE (Hewlett Packard Enterprise)
- URL: https://h10145.www1.hpe.com/downloads/
- Search for "MIB" or "SNMP" in software downloads
- Look for ProCurve or Aruba switch firmware

### Aruba Networks
- URL: https://support.arubanetworks.com/Downloads
- Search for switch firmware or MIB downloads
- Look for ArubaOS downloads

### Cisco
- URL: https://www.cisco.com/c/en/us/support/index.html
- Search for "MIB" in support downloads
- Available in public repositories (already downloaded)

## Installation
1. Download MIB files from vendor websites
2. Place them in the appropriate vendor folder
3. Update your SNMP tools to use these MIBs for better OID resolution

## Base OIDs
- Allied Telesis: 1.3.6.1.4.1.207.1
- HPE: 1.3.6.1.4.1.11.2
- Aruba: 1.3.6.1.4.1.14823
- Cisco: 1.3.6.1.4.1.9
- D-Link: 1.3.6.1.4.1.171
"""
        
        with open(self.base_dir / "MIB_DOWNLOAD_INSTRUCTIONS.md", 'w') as f:
            f.write(instructions)
            
        print("  ✓ Download instructions created")

def main():
    """Main function"""
    print("=== Advanced MIB Downloader ===")
    
    downloader = AdvancedMIBDownloader()
    
    # Download standard MIBs
    downloader.download_standard_mibs()
    
    # Download Cisco MIBs
    downloader.download_cisco_mibs()
    
    # Create vendor placeholders
    downloader.create_vendor_placeholders()
    
    # Create instructions
    downloader.create_download_instructions()
    
    print("\n=== MIB Download Complete ===")
    print("Standard and Cisco MIBs downloaded")
    print("Vendor placeholders created")
    print("Check MIB_DOWNLOAD_INSTRUCTIONS.md for manual download links")

if __name__ == "__main__":
    main()
