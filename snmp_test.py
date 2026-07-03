#!/usr/bin/env python3
"""
SNMP Test Tool
Tests SNMP walk on a switch using its private OID space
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

def snmp_walk_test(switch_ip, snmp_community, vendor_oid):
    """Perform SNMP walk on switch using its private OID space"""
    print(f"=== SNMP Walk Test for {switch_ip} ===")
    print(f"Vendor OID: {vendor_oid}")
    print(f"SNMP Community: {snmp_community}")
    print()
    
    # Construct the private OID base
    private_oid_base = f"1.3.6.1.4.1.{vendor_oid}"
    print(f"Walking OID: {private_oid_base}")
    print("=" * 60)
    
    try:
        count = 0
        max_results = 20  # Limit to 20 results to avoid hanging
        
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity(private_oid_base)),
            lexicographicMode=False):
            
            if errorIndication:
                print(f"Error indication: {errorIndication}")
                break
            elif errorStatus:
                print(f"Error status: {errorStatus} at {errorIndex}")
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    oid_str = str(oid)
                    value_str = str(value)
                    
                    if count < max_results:
                        print(f"{oid_str:<50} = {value_str}")
                        count += 1
                    else:
                        print(f"... (showing first {max_results} results only)")
                        break
                
                if count >= max_results:
                    break
        
        print(f"\nTotal OIDs found: {count}")
        
    except Exception as e:
        print(f"Error during SNMP walk: {e}")

def test_specific_oids(switch_ip, snmp_community, vendor_oid):
    """Test specific common OIDs for the vendor"""
    print(f"\n=== Testing Specific OIDs for Vendor {vendor_oid} ===")
    
    # HP/Aruba specific OIDs
    hp_oids = [
        ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.1", "HP VLAN Names"),
        ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.2", "HP VLAN Status"),
        ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.3", "HP VLAN Type"),
        ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.4", "HP VLAN Index"),
        ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.5", "HP VLAN Ports"),
        ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.6", "HP VLAN Description"),
    ]
    
    print("Testing HP/Aruba specific OIDs:")
    for oid, description in hp_oids:
        try:
            count = 0
            print(f"\n{description}:")
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False):
                
                if errorIndication:
                    print(f"  Error: {errorIndication}")
                    break
                elif errorStatus:
                    print(f"  Error: {errorStatus}")
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        if count < 5:  # Show first 5 entries
                            print(f"  {oid_str:<50} = {str(value)}")
                        count += 1
                    if count >= 5:
                        print(f"  ... (showing first 5 of {count} entries)")
                        break
                break
        except Exception as e:
            print(f"{oid:<50} = Error: {e}")
    
    # Test some common private OIDs
    common_private_oids = [
        f"1.3.6.1.4.1.{vendor_oid}.1.1.1.0",  # System description
        f"1.3.6.1.4.1.{vendor_oid}.1.1.2.0",  # System name
        f"1.3.6.1.4.1.{vendor_oid}.1.1.3.0",  # System uptime
        f"1.3.6.1.4.1.{vendor_oid}.1.1.4.0",  # System contact
        f"1.3.6.1.4.1.{vendor_oid}.1.1.5.0",  # System location
    ]
    
    print(f"\nTesting common private OIDs for vendor {vendor_oid}:")
    for oid in common_private_oids:
        try:
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid))):
                
                if errorIndication:
                    print(f"{oid:<50} = Error: {errorIndication}")
                elif errorStatus:
                    print(f"{oid:<50} = Error: {errorStatus}")
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        print(f"{oid_str:<50} = {str(value)}")
                break
        except Exception as e:
            print(f"{oid:<50} = Error: {e}")

def test_standard_oids(switch_ip, snmp_community):
    """Test standard SNMP OIDs to see what's available"""
    print(f"\n=== Testing Standard SNMP OIDs for {switch_ip} ===")
    
    standard_oids = [
        "1.3.6.1.2.1.1.1.0",  # System description
        "1.3.6.1.2.1.1.2.0",  # System object ID
        "1.3.6.1.2.1.1.3.0",  # System uptime
        "1.3.6.1.2.1.1.4.0",  # System contact
        "1.3.6.1.2.1.1.5.0",  # System name
        "1.3.6.1.2.1.1.6.0",  # System location
        "1.3.6.1.2.1.1.7.0",  # System services
        "1.3.6.1.2.1.1.8.0",  # System date
        "1.3.6.1.2.1.1.9.0",  # System time
        "1.3.6.1.2.1.1.10.0", # System version
    ]
    
    for oid in standard_oids:
        try:
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False):
                
                if errorIndication:
                    break
                elif errorStatus:
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        print(f"{oid_str:<50} = {str(value)}")
                        break
                break
        except Exception as e:
            print(f"{oid:<50} = Error: {e}")

def test_interface_oids(switch_ip, snmp_community):
    """Test interface-related OIDs"""
    print(f"\n=== Testing Interface OIDs for {switch_ip} ===")
    
    # Test single OIDs first
    single_oids = [
        ("1.3.6.1.2.1.2.1.0", "Number of interfaces"),
    ]
    
    for oid, description in single_oids:
        try:
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid))):
                
                if errorIndication:
                    print(f"{oid:<50} = Error: {errorIndication}")
                elif errorStatus:
                    print(f"{oid:<50} = Error: {errorStatus}")
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        print(f"{oid_str:<50} = {str(value)} ({description})")
                break
        except Exception as e:
            print(f"{oid:<50} = Error: {e}")
    
    # Test table OIDs with limited results
    table_oids = [
        ("1.3.6.1.2.1.2.2.1.2", "Interface descriptions"),
        ("1.3.6.1.2.1.2.2.1.6", "Interface MAC addresses"),
        ("1.3.6.1.2.1.2.2.1.7", "Interface admin status"),
        ("1.3.6.1.2.1.2.2.1.8", "Interface operational status"),
    ]
    
    for oid, description in table_oids:
        try:
            count = 0
            print(f"\n{description}:")
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False):
                
                if errorIndication:
                    print(f"  Error: {errorIndication}")
                    break
                elif errorStatus:
                    print(f"  Error: {errorStatus}")
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        if count < 3:  # Show first 3 interfaces
                            print(f"  {oid_str:<50} = {str(value)}")
                        count += 1
                    if count >= 3:
                        print(f"  ... (showing first 3 of {count} interfaces)")
                        break
                break
        except Exception as e:
            print(f"{oid:<50} = Error: {e}")

def main():
    """Main function"""
    print("=== SNMP Private OID Test Tool ===")
    print()
    
    # Test just one switch first to avoid hanging
    switch_ip = "192.0.2.1"  # HP-CORE-SWITCH
    vendor_oid = "63364"
    description = "HP-CORE-SWITCH"
    snmp_community = "public"
    
    print(f"Testing: {description} ({switch_ip})")
    print(f"Vendor OID: {vendor_oid}")
    print("=" * 80)
    
    # Test 1: Standard SNMP OIDs
    test_standard_oids(switch_ip, snmp_community)
    
    # Test 2: Interface OIDs (limited)
    test_interface_oids(switch_ip, snmp_community)
    
    # Test 3: Walk the private OID space (limited)
    snmp_walk_test(switch_ip, snmp_community, vendor_oid)
    
    # Test 4: Test specific common OIDs
    test_specific_oids(switch_ip, snmp_community, vendor_oid)
    
    print("\n" + "=" * 80)
    print("Test completed!")
    print("=" * 80)

if __name__ == "__main__":
    main()
