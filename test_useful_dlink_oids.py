#!/usr/bin/env python3
"""
Test Useful D-Link OIDs
Tests specific OIDs that should contain useful data like PoE, cable diagnostics, etc.
"""

import sys
import os

# SNMP imports
try:
    from pysnmp.hlapi import *
    SNMP_AVAILABLE = True
except ImportError:
    print("Error: pysnmp not available. Install with: pip install pysnmp")
    sys.exit(1)

def test_oid(oid, description, timeout=5):
    """Test a single OID"""
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData("public"),
            UdpTransportTarget(("192.0.2.101", 161), timeout=timeout, retries=1),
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

def test_oid_walk(oid_base, description, max_results=10):
    """Test walking an OID base"""
    try:
        count = 0
        results = []
        
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData("public"),
            UdpTransportTarget(("192.0.2.101", 161), timeout=5, retries=1),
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

def main():
    """Test useful D-Link OIDs"""
    print("=== Testing Useful D-Link OIDs ===")
    print("Switch: 192.0.2.101 (DES-3528P)")
    print()
    
    # D-Link base OIDs from the MIB files
    useful_oids = [
        # PoE Management (from PoE.mib)
        ("1.3.6.1.4.1.171.12.24.1.1.1", "PoE System Power Limit"),
        ("1.3.6.1.4.1.171.12.24.1.1.2", "PoE System Power Disconnect Method"),
        ("1.3.6.1.4.1.171.12.24.2.1.1", "PoE System Info Unit ID"),
        ("1.3.6.1.4.1.171.12.24.2.1.2", "PoE System Info Total Power"),
        ("1.3.6.1.4.1.171.12.24.2.1.3", "PoE System Info Used Power"),
        ("1.3.6.1.4.1.171.12.24.2.1.4", "PoE System Info Available Power"),
        ("1.3.6.1.4.1.171.12.24.3.1.1", "PoE Port Control Enable"),
        ("1.3.6.1.4.1.171.12.24.3.1.2", "PoE Port Control Priority"),
        ("1.3.6.1.4.1.171.12.24.3.1.3", "PoE Port Control User Defined Power"),
        ("1.3.6.1.4.1.171.12.24.4.1.1", "PoE Port Info Status"),
        ("1.3.6.1.4.1.171.12.24.4.1.2", "PoE Port Info Power"),
        ("1.3.6.1.4.1.171.12.24.4.1.3", "PoE Port Info Class"),
        
        # Cable Diagnostics (from CableDiag.mib)
        ("1.3.6.1.4.1.171.12.11.1.1.1", "Cable Diagnostic Port Status"),
        ("1.3.6.1.4.1.171.12.11.1.1.2", "Cable Diagnostic Cable Length"),
        ("1.3.6.1.4.1.171.12.11.1.1.3", "Cable Diagnostic Cable Status"),
        ("1.3.6.1.4.1.171.12.11.1.1.4", "Cable Diagnostic Cable Type"),
        
        # DDM (Digital Diagnostic Monitoring)
        ("1.3.6.1.4.1.171.12.10.1.1.1", "DDM Temperature"),
        ("1.3.6.1.4.1.171.12.10.1.1.2", "DDM Voltage"),
        ("1.3.6.1.4.1.171.12.10.1.1.3", "DDM Bias Current"),
        ("1.3.6.1.4.1.171.12.10.1.1.4", "DDM Transmit Power"),
        ("1.3.6.1.4.1.171.12.10.1.1.5", "DDM Receive Power"),
        
        # Port Security
        ("1.3.6.1.4.1.171.12.7.1.1.1", "Port Security Enable"),
        ("1.3.6.1.4.1.171.12.7.1.1.2", "Port Security Max MAC Count"),
        ("1.3.6.1.4.1.171.12.7.1.1.3", "Port Security Violation Action"),
        
        # VLAN Management
        ("1.3.6.1.4.1.171.12.1.1.1.1", "VLAN Name"),
        ("1.3.6.1.4.1.171.12.1.1.1.2", "VLAN Status"),
        ("1.3.6.1.4.1.171.12.1.1.1.3", "VLAN Ports"),
        
        # System Information
        ("1.3.6.1.4.1.171.12.1.1.1.1.1", "System Temperature"),
        ("1.3.6.1.4.1.171.12.1.1.1.1.2", "System Fan Status"),
        ("1.3.6.1.4.1.171.12.1.1.1.1.3", "System Power Status"),
    ]
    
    print("Testing individual OIDs:")
    print("-" * 50)
    
    working_oids = []
    for oid, description in useful_oids:
        success, result = test_oid(oid, description)
        if success:
            print(f"✓ {description}")
            print(f"  {oid} = {result}")
            working_oids.append((oid, description, result))
        else:
            print(f"✗ {description}")
            print(f"  {oid} - {result}")
        print()
    
    print("=" * 60)
    print(f"Working OIDs: {len(working_oids)}/{len(useful_oids)}")
    print("=" * 60)
    
    # Test OID walks for base OIDs
    print("\nTesting OID walks:")
    print("-" * 50)
    
    base_oids = [
        ("1.3.6.1.4.1.171.12.24", "PoE Management"),
        ("1.3.6.1.4.1.171.12.11", "Cable Diagnostics"),
        ("1.3.6.1.4.1.171.12.10", "DDM"),
        ("1.3.6.1.4.1.171.12.7", "Port Security"),
        ("1.3.6.1.4.1.171.12.1", "VLAN Management"),
    ]
    
    for oid_base, description in base_oids:
        success, result, data = test_oid_walk(oid_base, description)
        if success and data:
            print(f"✓ {description}: {result}")
            for i, (oid_str, value) in enumerate(data[:3]):
                print(f"  {oid_str} = {str(value)[:50]}...")
            if len(data) > 3:
                print(f"  ... and {len(data) - 3} more")
        else:
            print(f"✗ {description}: {result}")
        print()
    
    print("Useful D-Link OID testing completed!")

if __name__ == "__main__":
    main()
