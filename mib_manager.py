#!/usr/bin/env python3
"""
MIB Manager
Handles MIB loading and OID resolution for better SNMP data interpretation
"""

import os
import sys
import re
from pathlib import Path

class MIBManager:
    def __init__(self, mibs_dir="MIBs"):
        """Initialize MIB Manager"""
        self.mibs_dir = Path(mibs_dir)
        self.oid_mappings = {}
        self.vendor_mibs = {
            'HP': 'MIBs/HP',
            'Aruba': 'MIBs/Aruba', 
            'D-Link': 'MIBs/D-Link',
            'Allied-Telesis': 'MIBs/Allied-Telesis',
            'Standard': 'MIBs/Standard'
        }
        self.load_mibs()
    
    def load_mibs(self):
        """Load MIB files and build OID mappings"""
        print("Loading MIB files...")
        
        for vendor, mib_path in self.vendor_mibs.items():
            vendor_path = self.mibs_dir / vendor
            if vendor_path.exists():
                print(f"  Loading {vendor} MIBs from {vendor_path}")
                self._load_vendor_mibs(vendor_path, vendor)
            else:
                print(f"  No MIBs found for {vendor} at {vendor_path}")
        
        print(f"Loaded {len(self.oid_mappings)} OID mappings")
    
    def _load_vendor_mibs(self, mib_path, vendor):
        """Load MIB files for a specific vendor"""
        for mib_file in mib_path.glob("*.mib"):
            try:
                with open(mib_file, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    self._parse_mib_content(content, vendor, mib_file.name)
            except Exception as e:
                print(f"    Error loading {mib_file}: {e}")
    
    def _parse_mib_content(self, content, vendor, filename):
        """Parse MIB content to extract OID definitions"""
        # Look for OID definitions in MIB format
        oid_patterns = [
            r'(\w+)\s+OBJECT IDENTIFIER\s*::=\s*\{([^}]+)\}',
            r'(\w+)\s+::=\s*\{([^}]+)\}',
            r'(\w+)\s+OBJECT-TYPE\s+SYNTAX\s+([^\s]+).*?::=\s*\{([^}]+)\}',
        ]
        
        for pattern in oid_patterns:
            matches = re.finditer(pattern, content, re.MULTILINE | re.DOTALL)
            for match in matches:
                name = match.group(1)
                oid = match.group(2) if len(match.groups()) >= 2 else match.group(2)
                
                # Clean up OID
                oid = oid.replace(' ', '').replace('\n', '').replace('\t', '')
                
                if oid and self._is_valid_oid(oid):
                    self.oid_mappings[oid] = {
                        'name': name,
                        'vendor': vendor,
                        'file': filename
                    }
        
        # Also look for specific OIDs we know about
        known_oids = {
            '1.3.6.1.2.1.1.1.0': 'sysDescr',
            '1.3.6.1.2.1.1.2.0': 'sysObjectID',
            '1.3.6.1.2.1.1.3.0': 'sysUpTime',
            '1.3.6.1.2.1.1.4.0': 'sysContact',
            '1.3.6.1.2.1.1.5.0': 'sysName',
            '1.3.6.1.2.1.1.6.0': 'sysLocation',
            '1.3.6.1.2.1.2.1.0': 'ifNumber',
            '1.3.6.1.2.1.2.2.1.1': 'ifIndex',
            '1.3.6.1.2.1.2.2.1.2': 'ifDescr',
            '1.3.6.1.2.1.2.2.1.3': 'ifType',
            '1.3.6.1.2.1.2.2.1.4': 'ifMtu',
            '1.3.6.1.2.1.2.2.1.5': 'ifSpeed',
            '1.3.6.1.2.1.2.2.1.6': 'ifPhysAddress',
            '1.3.6.1.2.1.2.2.1.7': 'ifAdminStatus',
            '1.3.6.1.2.1.2.2.1.8': 'ifOperStatus',
            '1.3.6.1.2.1.17.7.1.4.3.1.1': 'dot1qVlanIndex',
            '1.3.6.1.2.1.17.7.1.4.3.1.2': 'dot1qVlanName',
            '1.3.6.1.2.1.17.7.1.4.3.1.3': 'dot1qVlanStatus',
            # D-Link specific OIDs
            '1.3.6.1.4.1.171.10.105.2.1.1.1.1.1': 'dlinkVlanName',
            '1.3.6.1.4.1.171.10.105.2.1.1.1.1.2': 'dlinkVlanStatus',
            '1.3.6.1.4.1.171.10.105.2.1.1.1.1.3': 'dlinkVlanPorts',
            '1.3.6.1.4.1.171.10.105.2.1.1.1.1.4': 'dlinkVlanType',
            '1.3.6.1.4.1.171.10.105.2.1.1.1.1.5': 'dlinkVlanDescription',
        }
        
        for oid, name in known_oids.items():
            if oid not in self.oid_mappings:
                self.oid_mappings[oid] = {
                    'name': name,
                    'vendor': vendor,
                    'file': filename
                }
    
    def _is_valid_oid(self, oid):
        """Check if OID is valid"""
        try:
            # Basic OID validation
            parts = oid.split('.')
            if len(parts) < 2:
                return False
            for part in parts:
                if not part.isdigit():
                    return False
            return True
        except:
            return False
    
    def get_oid_name(self, oid):
        """Get human-readable name for OID"""
        oid_str = str(oid)
        
        # Direct match
        if oid_str in self.oid_mappings:
            return self.oid_mappings[oid_str]['name']
        
        # Try to find parent OID
        parts = oid_str.split('.')
        for i in range(len(parts) - 1, 0, -1):
            parent_oid = '.'.join(parts[:i])
            if parent_oid in self.oid_mappings:
                return f"{self.oid_mappings[parent_oid]['name']}.{'.'.join(parts[i:])}"
        
        return oid_str
    
    def get_vendor_for_oid(self, oid):
        """Get vendor for OID"""
        oid_str = str(oid)
        
        # Direct match
        if oid_str in self.oid_mappings:
            return self.oid_mappings[oid_str]['vendor']
        
        # Try to find parent OID
        parts = oid_str.split('.')
        for i in range(len(parts) - 1, 0, -1):
            parent_oid = '.'.join(parts[:i])
            if parent_oid in self.oid_mappings:
                return self.oid_mappings[parent_oid]['vendor']
        
        return "Unknown"
    
    def decode_value(self, oid, value, value_type=None):
        """Decode SNMP value based on OID and type"""
        oid_str = str(oid)
        value_str = str(value)
        
        # Handle different data types
        if value_type == 'OCTET STRING':
            # Try to decode as text
            try:
                # Remove null bytes and decode
                clean_value = value_str.replace('\x00', '').strip()
                if clean_value and clean_value.isprintable():
                    return clean_value
                else:
                    # Try different encodings
                    for encoding in ['utf-8', 'latin-1', 'ascii']:
                        try:
                            decoded = clean_value.encode('latin-1').decode(encoding)
                            if decoded.isprintable():
                                return decoded
                        except:
                            continue
                    return f"[Binary: {len(value_str)} bytes]"
            except:
                return f"[Binary: {len(value_str)} bytes]"
        
        elif value_type == 'INTEGER':
            try:
                return int(value_str)
            except:
                return value_str
        
        elif value_type == 'Counter32' or value_type == 'Counter64':
            try:
                return int(value_str)
            except:
                return value_str
        
        elif value_type == 'TimeTicks':
            try:
                ticks = int(value_str)
                # Convert to human readable time
                days = ticks // 86400
                hours = (ticks % 86400) // 3600
                minutes = (ticks % 3600) // 60
                seconds = ticks % 60
                return f"{days}d {hours}h {minutes}m {seconds}s"
            except:
                return value_str
        
        else:
            return value_str
    
    def list_available_mibs(self):
        """List available MIB files"""
        print("Available MIB files:")
        for vendor, mib_path in self.vendor_mibs.items():
            vendor_path = self.mibs_dir / vendor
            if vendor_path.exists():
                mib_files = list(vendor_path.glob("*.mib"))
                if mib_files:
                    print(f"  {vendor}:")
                    for mib_file in mib_files:
                        print(f"    - {mib_file.name}")
                else:
                    print(f"  {vendor}: No MIB files found")
            else:
                print(f"  {vendor}: Directory not found")
    
    def download_mib_info(self):
        """Provide information about where to download MIBs"""
        print("\nMIB Download Information:")
        print("=" * 50)
        print("HP/Aruba MIBs:")
        print("  - HP: https://support.hpe.com/hpesc/public/swd/detail?swItemId=MTX_2c4b4b4b4b4b4b4b")
        print("  - Aruba: https://support.arubanetworks.com/DownloadCenter/")
        print()
        print("D-Link MIBs:")
        print("  - https://www.dlink.com/en/support/technical-documents")
        print()
        print("Allied Telesis MIBs:")
        print("  - https://www.alliedtelesis.com/support/mibs")
        print()
        print("Standard MIBs:")
        print("  - RFC 1213 (MIB-II): https://tools.ietf.org/html/rfc1213")
        print("  - RFC 2863 (IF-MIB): https://tools.ietf.org/html/rfc2863")
        print("  - RFC 2674 (Q-BRIDGE-MIB): https://tools.ietf.org/html/rfc2674")

def main():
    """Test MIB Manager"""
    print("=== MIB Manager Test ===")
    
    mib_manager = MIBManager()
    
    # List available MIBs
    mib_manager.list_available_mibs()
    
    # Show download information
    mib_manager.download_mib_info()
    
    # Test OID resolution
    test_oids = [
        "1.3.6.1.2.1.1.1.0",  # System description
        "1.3.6.1.2.1.2.2.1.2",  # Interface descriptions
        "1.3.6.1.2.1.17.7.1.4.3.1.2",  # VLAN names
    ]
    
    print("\nOID Resolution Test:")
    for oid in test_oids:
        name = mib_manager.get_oid_name(oid)
        vendor = mib_manager.get_vendor_for_oid(oid)
        print(f"  {oid} -> {name} ({vendor})")

if __name__ == "__main__":
    main()
