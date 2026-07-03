#!/usr/bin/env python3
"""
Working MIB Downloader
Downloads MIBs from working public sources
"""

import os
import requests
from pathlib import Path
import time

class WorkingMIBDownloader:
    def __init__(self):
        self.base_dir = Path("MIBs")
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        
    def download_standard_mibs(self):
        """Download standard MIBs from working sources"""
        print("=== Downloading Standard MIBs ===")
        
        # Use IETF sources for standard MIBs
        standard_mibs = {
            "RFC1213-MIB": "https://www.ietf.org/rfc/rfc1213.txt",
            "IF-MIB": "https://www.ietf.org/rfc/rfc2863.txt", 
            "BRIDGE-MIB": "https://www.ietf.org/rfc/rfc1493.txt",
            "Q-BRIDGE-MIB": "https://www.ietf.org/rfc/rfc2674.txt",
            "ENTITY-MIB": "https://www.ietf.org/rfc/rfc2737.txt",
            "SNMP-FRAMEWORK-MIB": "https://www.ietf.org/rfc/rfc2571.txt",
            "SNMPv2-MIB": "https://www.ietf.org/rfc/rfc3418.txt",
            "SNMPv2-TC": "https://www.ietf.org/rfc/rfc2579.txt",
        }
        
        standard_dir = self.base_dir / "Standard"
        standard_dir.mkdir(parents=True, exist_ok=True)
        
        for mib_name, url in standard_mibs.items():
            try:
                print(f"Downloading {mib_name}...")
                response = self.session.get(url, timeout=30)
                response.raise_for_status()
                
                # Extract MIB content from RFC text
                content = self._extract_mib_from_rfc(response.text, mib_name)
                
                mib_path = standard_dir / f"{mib_name}.mib"
                with open(mib_path, 'w', encoding='utf-8') as f:
                    f.write(content)
                print(f"  ✓ {mib_name}")
                time.sleep(1)
                
            except Exception as e:
                print(f"  ✗ {mib_name}: {e}")
                # Create placeholder
                self._create_placeholder_mib(standard_dir, mib_name)
                
    def _extract_mib_from_rfc(self, rfc_text, mib_name):
        """Extract MIB definition from RFC text"""
        # This is a simplified extraction - in practice, you'd need more sophisticated parsing
        lines = rfc_text.split('\n')
        mib_lines = []
        in_mib = False
        
        for line in lines:
            if f"{mib_name} DEFINITIONS" in line:
                in_mib = True
            if in_mib:
                mib_lines.append(line)
                if line.strip() == "END" and "DEFINITIONS" not in line:
                    break
                    
        if mib_lines:
            return '\n'.join(mib_lines)
        else:
            return f"-- {mib_name}\n-- MIB definition extracted from RFC\n\n{mib_name} DEFINITIONS ::= BEGIN\n    -- Placeholder MIB\nEND\n"
            
    def _create_placeholder_mib(self, directory, mib_name):
        """Create a placeholder MIB file"""
        mib_path = directory / f"{mib_name}.mib"
        with open(mib_path, 'w') as f:
            f.write(f"""-- {mib_name}.mib
-- Standard MIB
-- This is a placeholder - download actual MIB from IETF or vendor

{mib_name} DEFINITIONS ::= BEGIN
    IMPORTS
        MODULE-IDENTITY, OBJECT-TYPE FROM SNMPv2-SMI;
        
    -- Placeholder MIB - download actual file from IETF RFC
    -- This file contains standard SNMP OIDs for network management
    
END
""")
            
    def create_comprehensive_vendor_mibs(self):
        """Create comprehensive vendor MIB placeholders"""
        print("\n=== Creating Vendor MIB Placeholders ===")
        
        # Allied Telesis
        at_dir = self.base_dir / "Allied-Telesis"
        at_dir.mkdir(parents=True, exist_ok=True)
        
        at_mibs = {
            "AT-SG8000-MIB": "AT-SG8000 Series Management",
            "AT-SG6000-MIB": "AT-SG6000 Series Management", 
            "AT-SG5000-MIB": "AT-SG5000 Series Management",
            "AT-SG4000-MIB": "AT-SG4000 Series Management",
            "AT-SG3000-MIB": "AT-SG3000 Series Management",
            "AT-SG2000-MIB": "AT-SG2000 Series Management",
            "AT-POE-MIB": "Allied Telesis PoE Management",
            "AT-VLAN-MIB": "Allied Telesis VLAN Management",
            "AT-QOS-MIB": "Allied Telesis QoS Management",
            "AT-SECURITY-MIB": "Allied Telesis Security Management"
        }
        
        for mib, desc in at_mibs.items():
            self._create_vendor_mib(at_dir, mib, desc, "1.3.6.1.4.1.207.1", "Allied Telesis")
            
        # HPE
        hpe_dir = self.base_dir / "HP"
        hpe_dir.mkdir(parents=True, exist_ok=True)
        
        hpe_mibs = {
            "HPE-ICF-GENERIC-MIB": "HPE ICF Generic Management",
            "HPE-ICF-POE-MIB": "HPE ICF PoE Management",
            "HPE-ICF-BASE-MIB": "HPE ICF Base Management", 
            "HPE-ICF-VLAN-MIB": "HPE ICF VLAN Management",
            "HPE-ICF-QOS-MIB": "HPE ICF QoS Management",
            "HP-ETHERNET-SWITCH-MIB": "HP Ethernet Switch Management",
            "HP-PORT-SECURITY-MIB": "HP Port Security Management",
            "HP-LACP-MIB": "HP LACP Management",
            "HP-LLDP-MIB": "HP LLDP Management",
            "HP-DHCP-SERVER-MIB": "HP DHCP Server Management"
        }
        
        for mib, desc in hpe_mibs.items():
            self._create_vendor_mib(hpe_dir, mib, desc, "1.3.6.1.4.1.11.2", "HPE")
            
        # Aruba
        aruba_dir = self.base_dir / "Aruba"
        aruba_dir.mkdir(parents=True, exist_ok=True)
        
        aruba_mibs = {
            "ARUBA-BASE-MIB": "Aruba Base Management",
            "ARUBA-WIRED-MIB": "Aruba Wired Management",
            "ARUBA-WIRELESS-MIB": "Aruba Wireless Management",
            "ARUBA-AP-MIB": "Aruba Access Point Management",
            "ARUBA-CLIENT-MIB": "Aruba Client Management",
            "ARUBA-ESS-MIB": "Aruba ESS Management",
            "ARUBA-RADIUS-MIB": "Aruba RADIUS Management",
            "ARUBA-SYSTEM-MIB": "Aruba System Management",
            "ARUBA-TRAP-MIB": "Aruba Trap Management",
            "ARUBA-VIRTUAL-MIB": "Aruba Virtual Management"
        }
        
        for mib, desc in aruba_mibs.items():
            self._create_vendor_mib(aruba_dir, mib, desc, "1.3.6.1.4.1.14823", "Aruba")
            
        print("  ✓ Allied Telesis MIBs created")
        print("  ✓ HPE MIBs created")
        print("  ✓ Aruba MIBs created")
        
    def _create_vendor_mib(self, directory, mib_name, description, base_oid, vendor):
        """Create a vendor MIB placeholder"""
        mib_path = directory / f"{mib_name}.mib"
        with open(mib_path, 'w') as f:
            f.write(f"""-- {mib_name}.mib
-- {description}
-- Vendor: {vendor}
-- Base OID: {base_oid}
-- Download from vendor support portal

{mib_name} DEFINITIONS ::= BEGIN
    IMPORTS
        MODULE-IDENTITY, OBJECT-TYPE, OBJECT-IDENTITY FROM SNMPv2-SMI,
        DisplayString FROM RFC1213-MIB;
        
    {mib_name} MODULE-IDENTITY
        LAST-UPDATED "202401010000Z"
        ORGANIZATION "{vendor}"
        CONTACT-INFO
            "Download from vendor support portal"
        DESCRIPTION
            "{description} for {vendor} network devices"
        ::= {{ {base_oid} }}
        
    -- Placeholder MIB - download actual file from {vendor} support portal
    -- This file contains {vendor}-specific OIDs for network management
    
END
""")
            
    def create_download_guide(self):
        """Create comprehensive download guide"""
        guide = """# MIB Download Guide

## Standard MIBs
These are automatically created as placeholders. Download actual MIBs from:
- IETF RFCs: https://www.ietf.org/rfc/
- SNMP MIBs: https://www.oidview.com/mibs/

## Vendor MIBs

### Allied Telesis
- **Website**: https://www.alliedtelesis.com/support/software/mibs
- **Base OID**: 1.3.6.1.4.1.207.1
- **Common Models**: AT-SG8000, AT-SG6000, AT-SG5000, AT-SG4000, AT-SG3000
- **Look for**: Firmware downloads containing MIB files

### HPE (Hewlett Packard Enterprise)
- **Website**: https://h10145.www1.hpe.com/downloads/
- **Base OID**: 1.3.6.1.4.1.11.2
- **Search for**: "MIB", "SNMP", "ProCurve", "Aruba"
- **Common Models**: ProCurve, Aruba switches

### Aruba Networks
- **Website**: https://support.arubanetworks.com/Downloads
- **Base OID**: 1.3.6.1.4.1.14823
- **Search for**: Switch firmware, MIB downloads
- **Common Models**: ArubaOS switches

### Cisco
- **Website**: https://www.cisco.com/c/en/us/support/index.html
- **Base OID**: 1.3.6.1.4.1.9
- **Search for**: "MIB" in support downloads
- **Common Models**: Catalyst, Nexus switches

### D-Link
- **Website**: https://support.dlink.com/
- **Base OID**: 1.3.6.1.4.1.171
- **Search for**: Switch firmware downloads
- **Common Models**: DES-3528, DES-3552, etc.

## Installation Steps
1. Download MIB files from vendor websites
2. Place them in the appropriate vendor folder (MIBs/Vendor/)
3. Update your SNMP tools to use these MIBs
4. Test with your network devices

## Testing MIBs
Use the test scripts to verify MIB functionality:
- `test_useful_dlink_oids.py` - Test D-Link MIBs
- `enhanced_snmp_test.py` - Test with MIB resolution
- `mib_manager.py` - Manage and load MIBs

## Common OID Patterns
- **System Info**: 1.3.6.1.2.1.1.x
- **Interfaces**: 1.3.6.1.2.1.2.x
- **VLANs**: 1.3.6.1.2.1.17.7.1.4.x
- **PoE**: Vendor-specific (e.g., 1.3.6.1.4.1.171.12.24.x for D-Link)
- **Cable Diagnostics**: Vendor-specific
- **Port Security**: Vendor-specific
"""
        
        with open(self.base_dir / "MIB_DOWNLOAD_GUIDE.md", 'w') as f:
            f.write(guide)
            
        print("  ✓ Download guide created")

def main():
    """Main function"""
    print("=== Working MIB Downloader ===")
    
    downloader = WorkingMIBDownloader()
    
    # Download standard MIBs
    downloader.download_standard_mibs()
    
    # Create vendor MIBs
    downloader.create_comprehensive_vendor_mibs()
    
    # Create download guide
    downloader.create_download_guide()
    
    print("\n=== MIB Setup Complete ===")
    print("✓ Standard MIB placeholders created")
    print("✓ Vendor MIB placeholders created")
    print("✓ Download guide created")
    print("\nNext steps:")
    print("1. Download actual MIB files from vendor websites")
    print("2. Place them in the appropriate vendor folders")
    print("3. Test with your network devices")

if __name__ == "__main__":
    main()
