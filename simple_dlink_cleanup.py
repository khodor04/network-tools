#!/usr/bin/env python3
"""
Simple D-Link MIB Cleanup
Tests known working OIDs and removes MIB files that don't contain them
"""

import os
import sys
from pathlib import Path

# SNMP imports
try:
    from pysnmp.hlapi import *
    SNMP_AVAILABLE = True
except ImportError:
    print("Error: pysnmp not available. Install with: pip install pysnmp")
    sys.exit(1)

def test_known_working_oids():
    """Test the OIDs we know work with the D-Link switch"""
    test_switch_ip = "192.0.2.101"  # DES-3528P
    snmp_community = "public"
    
    # Known working OIDs from our previous test
    working_oids = [
        "1.3.6.1.4.1.171.11.105.2.2.1.1.1.0",  # D-Link VLAN Name
        "1.3.6.1.4.1.171.11.105.2.2.1.1.2.0",  # D-Link VLAN Status
        "1.3.6.1.4.1.171.11.105.2.2.1.1.4.0",  # D-Link VLAN Type
        "1.3.6.1.4.1.171.11.105.2.2.1.2.1.0",  # D-Link Port Status
        "1.3.6.1.4.1.171.11.105.2.2.1.2.2.0",  # D-Link Port Status
    ]
    
    print("Testing known working OIDs...")
    working_count = 0
    
    for oid in working_oids:
        try:
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((test_switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid))):
                
                if errorIndication:
                    print(f"  ✗ {oid} - {errorIndication}")
                elif errorStatus:
                    print(f"  ✗ {oid} - {errorStatus}")
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        print(f"  ✓ {oid} = {str(value)[:50]}...")
                        working_count += 1
                break
        except Exception as e:
            print(f"  ✗ {oid} - {e}")
    
    print(f"Working OIDs: {working_count}/{len(working_oids)}")
    return working_count > 0

def find_mibs_with_working_oids():
    """Find MIB files that contain the working OIDs"""
    mibs_dir = Path("MIBs/D-Link")
    working_oids = [
        "1.3.6.1.4.1.171.11.105.2.2.1.1.1.0",
        "1.3.6.1.4.1.171.11.105.2.2.1.1.2.0", 
        "1.3.6.1.4.1.171.11.105.2.2.1.1.4.0",
        "1.3.6.1.4.1.171.11.105.2.2.1.2.1.0",
        "1.3.6.1.4.1.171.11.105.2.2.1.2.2.0",
    ]
    
    useful_mibs = []
    useless_mibs = []
    
    print("\nScanning MIB files for working OIDs...")
    
    # Find all MIB files
    mib_files = []
    for root, dirs, files in os.walk(mibs_dir):
        for file in files:
            if file.endswith('.mib'):
                mib_files.append(Path(root) / file)
    
    print(f"Found {len(mib_files)} MIB files to scan")
    
    for mib_file in mib_files:
        try:
            with open(mib_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
                # Check if any working OID is mentioned in this file
                found_oids = []
                for oid in working_oids:
                    # Look for the OID or parts of it
                    oid_parts = oid.split('.')
                    for i in range(len(oid_parts) - 1, 0, -1):
                        partial_oid = '.'.join(oid_parts[:i])
                        if partial_oid in content:
                            found_oids.append(partial_oid)
                            break
                
                if found_oids:
                    useful_mibs.append((mib_file, found_oids))
                    print(f"  ✓ {mib_file.name} - Found: {found_oids}")
                else:
                    useless_mibs.append((mib_file, "No working OIDs found"))
                    print(f"  ✗ {mib_file.name} - No working OIDs found")
                    
        except Exception as e:
            useless_mibs.append((mib_file, f"Error: {e}"))
            print(f"  ✗ {mib_file.name} - Error: {e}")
    
    return useful_mibs, useless_mibs

def cleanup_useless_mibs(useless_mibs):
    """Remove useless MIB files"""
    if not useless_mibs:
        print("No useless MIBs to remove")
        return
    
    print(f"\nRemoving {len(useless_mibs)} useless MIB files...")
    removed_count = 0
    
    for mib_file, reason in useless_mibs:
        try:
            mib_file.unlink()  # Delete file
            print(f"  Removed: {mib_file.name}")
            removed_count += 1
        except Exception as e:
            print(f"  Error removing {mib_file.name}: {e}")
    
    print(f"Removed {removed_count} useless MIB files")

def main():
    """Main function"""
    print("=== Simple D-Link MIB Cleanup ===")
    print()
    
    # First test if our known OIDs still work
    if not test_known_working_oids():
        print("ERROR: Known working OIDs are not responding!")
        print("Cannot proceed with cleanup.")
        return
    
    # Find MIBs with working OIDs
    useful_mibs, useless_mibs = find_mibs_with_working_oids()
    
    print(f"\nResults:")
    print(f"  Useful MIBs: {len(useful_mibs)}")
    print(f"  Useless MIBs: {len(useless_mibs)}")
    
    if useful_mibs:
        print(f"\nUseful MIB files:")
        for mib_file, oids in useful_mibs:
            print(f"  ✓ {mib_file.name}")
    
    if useless_mibs:
        print(f"\nUseless MIB files:")
        for mib_file, reason in useless_mibs:
            print(f"  ✗ {mib_file.name} - {reason}")
        
        # Ask for confirmation
        response = input(f"\nDo you want to remove {len(useless_mibs)} useless MIB files? (y/n): ")
        if response.lower() == 'y':
            cleanup_useless_mibs(useless_mibs)
        else:
            print("Cleanup cancelled")
    
    print("\nD-Link MIB cleanup completed!")

if __name__ == "__main__":
    main()
