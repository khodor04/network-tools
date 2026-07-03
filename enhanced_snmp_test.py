#!/usr/bin/env python3
"""
Enhanced SNMP Test Tool with MIB Support
Tests SNMP queries with proper MIB-based decoding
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

# Import our MIB manager
try:
    from mib_manager import MIBManager
    MIB_AVAILABLE = True
except ImportError:
    print("Warning: MIB Manager not available. Install mib_manager.py")
    MIB_AVAILABLE = False

def enhanced_snmp_test(switch_ip, snmp_community, mib_manager=None):
    """Enhanced SNMP test with MIB support"""
    print(f"=== Enhanced SNMP Test for {switch_ip} ===")
    print(f"SNMP Community: {snmp_community}")
    print()
    
    # Basic system information
    basic_oids = [
        ("1.3.6.1.2.1.1.1.0", "System Description", "OCTET STRING"),
        ("1.3.6.1.2.1.1.2.0", "System Object ID", "OBJECT IDENTIFIER"),
        ("1.3.6.1.2.1.1.3.0", "System Uptime", "TimeTicks"),
        ("1.3.6.1.2.1.1.4.0", "System Contact", "OCTET STRING"),
        ("1.3.6.1.2.1.1.5.0", "System Name", "OCTET STRING"),
        ("1.3.6.1.2.1.1.6.0", "System Location", "OCTET STRING"),
    ]
    
    print("Basic System Information:")
    for oid, description, value_type in basic_oids:
        try:
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid))):
                
                if errorIndication:
                    print(f"  {description}: Error - {errorIndication}")
                elif errorStatus:
                    print(f"  {description}: Error - {errorStatus}")
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        if mib_manager:
                            decoded_value = mib_manager.decode_value(oid_str, value, value_type)
                            oid_name = mib_manager.get_oid_name(oid_str)
                            print(f"  {description}: {decoded_value}")
                            print(f"    OID: {oid_name} ({oid_str})")
                        else:
                            print(f"  {description}: {str(value)}")
                break
        except Exception as e:
            print(f"  {description}: Exception - {e}")
    
    print()

def enhanced_vlan_test(switch_ip, snmp_community, mib_manager=None):
    """Enhanced VLAN test with MIB support"""
    print("Enhanced VLAN Information:")
    
    # VLAN OIDs with proper types
    vlan_oids = [
        ("1.3.6.1.2.1.17.7.1.4.3.1.1", "VLAN Index", "INTEGER"),
        ("1.3.6.1.2.1.17.7.1.4.3.1.2", "VLAN Name", "OCTET STRING"),
        ("1.3.6.1.2.1.17.7.1.4.3.1.3", "VLAN Status", "INTEGER"),
    ]
    
    for oid, description, value_type in vlan_oids:
        try:
            count = 0
            print(f"\n  {description}:")
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False):
                
                if errorIndication:
                    print(f"    Error: {errorIndication}")
                    break
                elif errorStatus:
                    print(f"    Error: {errorStatus}")
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        if count < 10:  # Show first 10 entries
                            if mib_manager:
                                decoded_value = mib_manager.decode_value(oid_str, value, value_type)
                                oid_name = mib_manager.get_oid_name(oid_str)
                                print(f"    {oid_name} = {decoded_value}")
                            else:
                                print(f"    {oid_str} = {str(value)}")
                            count += 1
                        else:
                            print(f"    ... (showing first 10 of {count} entries)")
                            break
                    if count >= 10:
                        break
            if count == 0:
                print("    No entries found")
        except Exception as e:
            print(f"    Exception: {e}")
    
    print()

def enhanced_interface_test(switch_ip, snmp_community, mib_manager=None):
    """Enhanced interface test with MIB support"""
    print("Enhanced Interface Information:")
    
    # Interface OIDs
    interface_oids = [
        ("1.3.6.1.2.1.2.2.1.2", "Interface Description", "OCTET STRING"),
        ("1.3.6.1.2.1.2.2.1.6", "Interface MAC Address", "OCTET STRING"),
        ("1.3.6.1.2.1.2.2.1.7", "Interface Admin Status", "INTEGER"),
        ("1.3.6.1.2.1.2.2.1.8", "Interface Operational Status", "INTEGER"),
    ]
    
    for oid, description, value_type in interface_oids:
        try:
            count = 0
            print(f"\n  {description}:")
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False):
                
                if errorIndication:
                    print(f"    Error: {errorIndication}")
                    break
                elif errorStatus:
                    print(f"    Error: {errorStatus}")
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        if count < 5:  # Show first 5 interfaces
                            if mib_manager:
                                decoded_value = mib_manager.decode_value(oid_str, value, value_type)
                                oid_name = mib_manager.get_oid_name(oid_str)
                                print(f"    {oid_name} = {decoded_value}")
                            else:
                                print(f"    {oid_str} = {str(value)}")
                            count += 1
                        else:
                            print(f"    ... (showing first 5 of {count} interfaces)")
                            break
                    if count >= 5:
                        break
            if count == 0:
                print("    No interfaces found")
        except Exception as e:
            print(f"    Exception: {e}")
    
    print()

def test_vendor_specific_oids(switch_ip, snmp_community, vendor, mib_manager=None):
    """Test vendor-specific OIDs"""
    print(f"Vendor-Specific OIDs for {vendor}:")
    
    # Vendor-specific OIDs based on detected vendor
    vendor_oids = {
        'HP': [
            ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.1", "HP VLAN Names", "OCTET STRING"),
            ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.2", "HP VLAN Status", "INTEGER"),
        ],
        'Aruba': [
            ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.1", "Aruba VLAN Names", "OCTET STRING"),
            ("1.3.6.1.4.1.11.2.14.11.5.1.1.1.2.1.1.2", "Aruba VLAN Status", "INTEGER"),
        ],
        'D-Link': [
            ("1.3.6.1.4.1.171.10.105.2.1.1.1.1.1", "D-Link VLAN Names", "OCTET STRING"),
            ("1.3.6.1.4.1.171.10.105.2.1.1.1.1.2", "D-Link VLAN Status", "INTEGER"),
        ]
    }
    
    if vendor in vendor_oids:
        for oid, description, value_type in vendor_oids[vendor]:
            try:
                count = 0
                print(f"\n  {description}:")
                for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                    SnmpEngine(),
                    CommunityData(snmp_community),
                    UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
                    ContextData(),
                    ObjectType(ObjectIdentity(oid)),
                    lexicographicMode=False):
                    
                    if errorIndication:
                        print(f"    Error: {errorIndication}")
                        break
                    elif errorStatus:
                        print(f"    Error: {errorStatus}")
                        break
                    else:
                        for varBind in varBinds:
                            oid_str, value = varBind
                            if count < 5:  # Show first 5 entries
                                if mib_manager:
                                    decoded_value = mib_manager.decode_value(oid_str, value, value_type)
                                    oid_name = mib_manager.get_oid_name(oid_str)
                                    print(f"    {oid_name} = {decoded_value}")
                                else:
                                    print(f"    {oid_str} = {str(value)}")
                                count += 1
                            else:
                                print(f"    ... (showing first 5 of {count} entries)")
                                break
                        if count >= 5:
                            break
                if count == 0:
                    print("    No entries found")
            except Exception as e:
                print(f"    Exception: {e}")
    else:
        print(f"  No specific OIDs defined for {vendor}")
    
    print()

def detect_vendor(switch_ip, snmp_community):
    """Detect switch vendor from system OID"""
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.1.2.0"))):
            
            if errorIndication or errorStatus:
                return "Unknown"
            
            for varBind in varBinds:
                oid_str, value = varBind
                oid = str(value)
                
                # Check for vendor OIDs
                if oid.startswith("1.3.6.1.4.1.11.2.3.7.8"):  # HP
                    return "HP"
                elif oid.startswith("1.3.6.1.4.1.11.2.3.7.11"):  # Aruba
                    return "Aruba"
                elif oid.startswith("1.3.6.1.4.1.171.10.105"):  # D-Link
                    return "D-Link"
                elif oid.startswith("1.3.6.1.4.1.207"):  # Allied Telesis
                    return "Allied-Telesis"
                else:
                    return "Unknown"
            break
    except:
        return "Unknown"

def main():
    """Main function"""
    print("=== Enhanced SNMP Test with MIB Support ===")
    print()
    
    # Initialize MIB Manager
    mib_manager = None
    if MIB_AVAILABLE:
        try:
            mib_manager = MIBManager()
            print("MIB Manager initialized successfully")
        except Exception as e:
            print(f"Warning: Could not initialize MIB Manager: {e}")
            mib_manager = None
    else:
        print("Warning: MIB Manager not available - using basic SNMP")
    
    print()
    
    # Test switches from your network
    test_switches = [
        ("192.0.2.1", "HP-CORE-SWITCH"),
        ("192.0.2.11", "Storage-SW1 (Aruba)"),
        ("192.0.2.101", "B2-SW-1 (D-Link)"),
    ]
    
    snmp_community = "public"
    
    for switch_ip, description in test_switches:
        print(f"{'='*80}")
        print(f"Testing: {description} ({switch_ip})")
        print(f"{'='*80}")
        
        # Detect vendor
        vendor = detect_vendor(switch_ip, snmp_community)
        print(f"Detected Vendor: {vendor}")
        print()
        
        # Enhanced tests
        enhanced_snmp_test(switch_ip, snmp_community, mib_manager)
        enhanced_interface_test(switch_ip, snmp_community, mib_manager)
        enhanced_vlan_test(switch_ip, snmp_community, mib_manager)
        test_vendor_specific_oids(switch_ip, snmp_community, vendor, mib_manager)
        
        print(f"{'='*80}")
        print()
    
    print("Enhanced test completed!")
    
    if mib_manager:
        print("\nMIB Manager Statistics:")
        print(f"  Loaded OID mappings: {len(mib_manager.oid_mappings)}")
        mib_manager.list_available_mibs()

if __name__ == "__main__":
    main()
