#!/usr/bin/env python3
"""
Advanced D-Link MIB Test
Tests each MIB file by walking its OID tree to find useful data
"""

import os
import sys
import re
from pathlib import Path

# SNMP imports
try:
    from pysnmp.hlapi import *
    SNMP_AVAILABLE = True
except ImportError:
    print("Error: pysnmp not available. Install with: pip install pysnmp")
    sys.exit(1)

class AdvancedDLinkTester:
    def __init__(self, mibs_dir="MIBs/D-Link"):
        """Initialize Advanced D-Link Tester"""
        self.mibs_dir = Path(mibs_dir)
        self.test_switch_ip = "192.0.2.101"  # DES-3528P
        self.snmp_community = "public"
        self.useful_mibs = []
        self.useless_mibs = []
        
    def extract_base_oids_from_mib(self, mib_file):
        """Extract base OIDs from MIB file"""
        base_oids = []
        try:
            with open(mib_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
                # Look for MODULE-IDENTITY and OBJECT IDENTIFIER definitions
                patterns = [
                    r'(\w+)\s+MODULE-IDENTITY.*?::=\s*\{([^}]+)\}',
                    r'(\w+)\s+OBJECT IDENTIFIER\s*::=\s*\{([^}]+)\}',
                ]
                
                for pattern in patterns:
                    matches = re.finditer(pattern, content, re.MULTILINE | re.DOTALL)
                    for match in matches:
                        name = match.group(1)
                        oid = match.group(2).replace(' ', '').replace('\n', '').replace('\t', '')
                        
                        if self._is_valid_oid(oid):
                            base_oids.append((name, oid))
                            
        except Exception as e:
            print(f"    Error reading {mib_file.name}: {e}")
        
        return base_oids
    
    def _is_valid_oid(self, oid):
        """Check if OID is valid"""
        try:
            parts = oid.split('.')
            if len(parts) < 3:  # Need at least 3 parts for a valid OID
                return False
            for part in parts:
                if not part.isdigit():
                    return False
            return True
        except:
            return False
    
    def test_oid_walk(self, oid_base, max_results=20):
        """Test walking an OID base"""
        try:
            count = 0
            results = []
            
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((self.test_switch_ip, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid_base)),
                lexicographicMode=False):
                
                if errorIndication:
                    return False, str(errorIndication), []
                elif errorStatus:
                    return False, str(errorStatus), []
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        results.append((str(oid_str), str(value)))
                        count += 1
                        if count >= max_results:
                            return True, f"Found {count} OIDs", results
                    if count >= max_results:
                        break
            return True, f"Found {count} OIDs", results
        except Exception as e:
            return False, str(e), []
    
    def test_mib_file(self, mib_file):
        """Test a single MIB file by walking its OID trees"""
        print(f"  Testing {mib_file.name}...")
        
        # Extract base OIDs from MIB file
        base_oids = self.extract_base_oids_from_mib(mib_file)
        
        if not base_oids:
            print(f"    No base OIDs found in {mib_file.name}")
            return False, "No base OIDs found", []
        
        print(f"    Found {len(base_oids)} base OIDs")
        
        # Test each base OID
        working_oids = []
        all_results = []
        
        for name, oid in base_oids:
            print(f"    Testing {name}: {oid}")
            success, result, data = self.test_oid_walk(oid)
            
            if success and data:
                working_oids.append((name, oid, len(data)))
                all_results.extend(data)
                print(f"      ✓ {name}: {result}")
                
                # Show first few results
                for i, (oid_str, value) in enumerate(data[:3]):
                    print(f"        {oid_str} = {str(value)[:50]}...")
                if len(data) > 3:
                    print(f"        ... and {len(data) - 3} more")
            else:
                print(f"      ✗ {name}: {result}")
        
        if working_oids:
            return True, f"Working OIDs: {len(working_oids)}", all_results
        else:
            return False, "No working OIDs found", []
    
    def test_all_mibs(self):
        """Test all MIB files"""
        print("=== Advanced D-Link MIB Testing ===")
        print(f"Testing switch: {self.test_switch_ip}")
        print(f"SNMP Community: {self.snmp_community}")
        print()
        
        # Find all MIB files
        mib_files = []
        for root, dirs, files in os.walk(self.mibs_dir):
            for file in files:
                if file.endswith('.mib'):
                    mib_files.append(Path(root) / file)
        
        print(f"Found {len(mib_files)} MIB files to test")
        print()
        
        # Test each MIB file
        for mib_file in mib_files:
            try:
                success, result, data = self.test_mib_file(mib_file)
                if success:
                    self.useful_mibs.append((mib_file, result, data))
                    print(f"  ✓ USEFUL: {mib_file.name} - {result}")
                else:
                    self.useless_mibs.append((mib_file, result))
                    print(f"  ✗ USELESS: {mib_file.name} - {result}")
            except Exception as e:
                self.useless_mibs.append((mib_file, f"Error: {e}"))
                print(f"  ✗ ERROR: {mib_file.name} - {e}")
            
            print()
        
        print("=" * 60)
        print("TESTING COMPLETE")
        print("=" * 60)
        print(f"Useful MIBs: {len(self.useful_mibs)}")
        print(f"Useless MIBs: {len(self.useless_mibs)}")
        print()
        
        return self.useful_mibs, self.useless_mibs
    
    def show_useful_data(self):
        """Show examples of useful data found"""
        if not self.useful_mibs:
            print("No useful MIBs found")
            return
        
        print("=== Useful Data Examples ===")
        for mib_file, result, data in self.useful_mibs:
            print(f"\n{mib_file.name}:")
            print(f"  {result}")
            print("  Sample data:")
            for i, (oid_str, value) in enumerate(data[:5]):
                print(f"    {oid_str} = {str(value)[:100]}")
            if len(data) > 5:
                print(f"    ... and {len(data) - 5} more entries")
    
    def cleanup_useless_mibs(self):
        """Remove useless MIB files"""
        if not self.useless_mibs:
            print("No useless MIBs to remove")
            return
        
        print(f"Removing {len(self.useless_mibs)} useless MIB files...")
        removed_count = 0
        
        for mib_file, reason in self.useless_mibs:
            try:
                mib_file.unlink()  # Delete file
                print(f"  Removed: {mib_file.name}")
                removed_count += 1
            except Exception as e:
                print(f"  Error removing {mib_file.name}: {e}")
        
        print(f"Removed {removed_count} useless MIB files")

def main():
    """Main function"""
    print("=== Advanced D-Link MIB Tester ===")
    print()
    
    tester = AdvancedDLinkTester()
    
    # Test all MIBs
    useful_mibs, useless_mibs = tester.test_all_mibs()
    
    # Show useful data examples
    tester.show_useful_data()
    
    if useless_mibs:
        print(f"\nUseless MIBs found: {len(useless_mibs)}")
        for mib_file, reason in useless_mibs:
            print(f"  ✗ {mib_file.name} - {reason}")
        
        # Ask for confirmation
        response = input(f"\nDo you want to remove {len(useless_mibs)} useless MIB files? (y/n): ")
        if response.lower() == 'y':
            tester.cleanup_useless_mibs()
        else:
            print("Cleanup cancelled")
    
    print("\nAdvanced D-Link MIB testing completed!")

if __name__ == "__main__":
    main()
