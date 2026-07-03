#!/usr/bin/env python3
"""
D-Link MIB Tester
Tests all D-Link MIB files and identifies which ones provide useful data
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

class DLinkMIBTester:
    def __init__(self, mibs_dir="MIBs/D-Link"):
        """Initialize D-Link MIB Tester"""
        self.mibs_dir = Path(mibs_dir)
        self.test_switch_ip = "192.0.2.101"  # DES-3528P
        self.snmp_community = "public"
        self.useful_mibs = []
        self.useless_mibs = []
        
    def test_single_oid(self, oid, timeout=3):
        """Test a single OID"""
        try:
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((self.test_switch_ip, 161), timeout=timeout, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid))):
                
                if errorIndication:
                    return False, str(errorIndication)
                elif errorStatus:
                    return False, str(errorStatus)
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        return True, str(value)
                break
        except Exception as e:
            return False, str(e)
    
    def test_oid_walk(self, oid_base, max_results=10):
        """Test walking an OID base"""
        try:
            count = 0
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((self.test_switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid_base)),
                lexicographicMode=False):
                
                if errorIndication:
                    return False, str(errorIndication)
                elif errorStatus:
                    return False, str(errorStatus)
                else:
                    for varBind in varBinds:
                        count += 1
                        if count >= max_results:
                            return True, f"Found {count} OIDs"
                    if count >= max_results:
                        break
            return True, f"Found {count} OIDs"
        except Exception as e:
            return False, str(e)
    
    def extract_oids_from_mib(self, mib_file):
        """Extract OIDs from MIB file"""
        oids = []
        try:
            with open(mib_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
                # Look for OID definitions - improved patterns for D-Link MIBs
                oid_patterns = [
                    r'(\w+)\s+OBJECT IDENTIFIER\s*::=\s*\{([^}]+)\}',
                    r'(\w+)\s+::=\s*\{([^}]+)\}',
                    r'(\w+)\s+OBJECT-TYPE.*?::=\s*\{([^}]+)\}',
                    r'(\w+)\s+MODULE-IDENTITY.*?::=\s*\{([^}]+)\}',
                    r'(\w+)\s+::=\s*\{([^}]+)\s+\d+\}',
                    r'(\w+)\s+OBJECT IDENTIFIER\s*::=\s*\{([^}]+)\s+\d+\}',
                ]
                
                for pattern in oid_patterns:
                    matches = re.finditer(pattern, content, re.MULTILINE | re.DOTALL)
                    for match in matches:
                        name = match.group(1)
                        oid = match.group(2) if len(match.groups()) >= 2 else match.group(2)
                        
                        # Clean up OID
                        oid = oid.replace(' ', '').replace('\n', '').replace('\t', '')
                        
                        if oid and self._is_valid_oid(oid):
                            oids.append((name, oid))
        except Exception as e:
            print(f"    Error reading {mib_file.name}: {e}")
        
        return oids
    
    def _is_valid_oid(self, oid):
        """Check if OID is valid"""
        try:
            parts = oid.split('.')
            if len(parts) < 2:
                return False
            for part in parts:
                if not part.isdigit():
                    return False
            return True
        except:
            return False
    
    def test_mib_file(self, mib_file):
        """Test a single MIB file"""
        print(f"  Testing {mib_file.name}...")
        
        # Extract OIDs from MIB file
        oids = self.extract_oids_from_mib(mib_file)
        
        if not oids:
            print(f"    No OIDs found in {mib_file.name}")
            return False, "No OIDs found"
        
        print(f"    Found {len(oids)} OIDs")
        
        # Test each OID
        working_oids = []
        for name, oid in oids[:10]:  # Test first 10 OIDs
            success, result = self.test_single_oid(oid)
            if success:
                working_oids.append((name, oid, result))
                print(f"      ✓ {name}: {oid} = {result[:50]}...")
            else:
                print(f"      ✗ {name}: {oid} - {result}")
        
        # If we found working OIDs, try walking the base OID
        if working_oids:
            base_oid = working_oids[0][1].split('.')[:-1]  # Remove last part
            base_oid_str = '.'.join(base_oid)
            
            print(f"    Testing walk on base OID: {base_oid_str}")
            walk_success, walk_result = self.test_oid_walk(base_oid_str)
            if walk_success:
                print(f"      ✓ Walk successful: {walk_result}")
                return True, f"Working OIDs: {len(working_oids)}, Walk: {walk_result}"
            else:
                print(f"      ✗ Walk failed: {walk_result}")
                return True, f"Working OIDs: {len(working_oids)} (no walk)"
        
        return False, "No working OIDs found"
    
    def test_all_mibs(self):
        """Test all MIB files in the D-Link directory"""
        print("=== D-Link MIB Testing ===")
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
                success, result = self.test_mib_file(mib_file)
                if success:
                    self.useful_mibs.append((mib_file, result))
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
    
    def cleanup_useless_mibs(self):
        """Remove useless MIB files"""
        if not self.useless_mibs:
            print("No useless MIBs to remove")
            return
        
        print("Removing useless MIB files...")
        removed_count = 0
        
        for mib_file, reason in self.useless_mibs:
            try:
                mib_file.unlink()  # Delete file
                print(f"  Removed: {mib_file.name} - {reason}")
                removed_count += 1
            except Exception as e:
                print(f"  Error removing {mib_file.name}: {e}")
        
        print(f"Removed {removed_count} useless MIB files")
    
    def create_useful_mibs_report(self):
        """Create a report of useful MIBs"""
        report_path = Path("DLink_Useful_MIBs_Report.txt")
        
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write("D-Link Useful MIBs Report\n")
            f.write("=" * 50 + "\n\n")
            f.write(f"Test Switch: {self.test_switch_ip}\n")
            f.write(f"SNMP Community: {self.snmp_community}\n")
            f.write(f"Total Useful MIBs: {len(self.useful_mibs)}\n\n")
            
            f.write("Useful MIB Files:\n")
            f.write("-" * 30 + "\n")
            for mib_file, result in self.useful_mibs:
                f.write(f"  {mib_file.name}\n")
                f.write(f"    Path: {mib_file}\n")
                f.write(f"    Result: {result}\n\n")
            
            f.write("Removed MIB Files:\n")
            f.write("-" * 30 + "\n")
            for mib_file, reason in self.useless_mibs:
                f.write(f"  {mib_file.name} - {reason}\n")
        
        print(f"Created report: {report_path}")

def main():
    """Main function"""
    print("=== D-Link MIB Cleanup Tool ===")
    print()
    
    tester = DLinkMIBTester()
    
    # Test all MIBs
    useful_mibs, useless_mibs = tester.test_all_mibs()
    
    if useful_mibs:
        print("Useful MIBs found:")
        for mib_file, result in useful_mibs:
            print(f"  ✓ {mib_file.name}")
        print()
    
    if useless_mibs:
        print("Useless MIBs found:")
        for mib_file, result in useless_mibs:
            print(f"  ✗ {mib_file.name} - {result}")
        print()
        
        # Ask for confirmation before cleanup
        response = input("Do you want to remove the useless MIB files? (y/n): ")
        if response.lower() == 'y':
            tester.cleanup_useless_mibs()
        else:
            print("Cleanup cancelled")
    
    # Create report
    tester.create_useful_mibs_report()
    
    print("\nD-Link MIB cleanup completed!")

if __name__ == "__main__":
    main()
