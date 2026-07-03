#!/usr/bin/env python3
"""
D-Link SNMP Test with MIB Support
Tests D-Link switches using their specific MIBs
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

def test_dlink_vlan_oids(switch_ip, snmp_community, mib_manager=None):
    """Test D-Link specific VLAN OIDs"""
    print(f"=== D-Link VLAN OIDs Test for {switch_ip} ===")
    
    # D-Link specific VLAN OIDs (based on actual MIB structure)
    dlink_vlan_oids = [
        ("1.3.6.1.4.1.171.11.105.2.2.1.1.1", "D-Link VLAN Name", "OCTET STRING"),
        ("1.3.6.1.4.1.171.11.105.2.2.1.1.2", "D-Link VLAN Status", "INTEGER"),
        ("1.3.6.1.4.1.171.11.105.2.2.1.1.3", "D-Link VLAN Ports", "OCTET STRING"),
        ("1.3.6.1.4.1.171.11.105.2.2.1.1.4", "D-Link VLAN Type", "INTEGER"),
        ("1.3.6.1.4.1.171.11.105.2.2.1.1.5", "D-Link VLAN Description", "OCTET STRING"),
    ]
    
    for oid, description, value_type in dlink_vlan_oids:
        try:
            count = 0
            print(f"\n{description}:")
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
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
                        if count < 10:  # Show first 10 entries
                            if mib_manager:
                                decoded_value = mib_manager.decode_value(oid_str, value, value_type)
                                oid_name = mib_manager.get_oid_name(oid_str)
                                print(f"  {oid_name} = {decoded_value}")
                            else:
                                print(f"  {oid_str} = {str(value)}")
                            count += 1
                        else:
                            print(f"  ... (showing first 10 of {count} entries)")
                            break
                    if count >= 10:
                        break
            if count == 0:
                print("  No entries found")
        except Exception as e:
            print(f"  Exception: {e}")
    
    print()

def test_dlink_interface_oids(switch_ip, snmp_community, mib_manager=None):
    """Test D-Link specific interface OIDs"""
    print(f"=== D-Link Interface OIDs Test for {switch_ip} ===")
    
    # D-Link specific interface OIDs (if any)
    dlink_interface_oids = [
        ("1.3.6.1.4.1.171.10.105.2.1.1.2.1.1", "D-Link Port Name", "OCTET STRING"),
        ("1.3.6.1.4.1.171.10.105.2.1.1.2.1.2", "D-Link Port Status", "INTEGER"),
        ("1.3.6.1.4.1.171.10.105.2.1.1.2.1.3", "D-Link Port Speed", "INTEGER"),
        ("1.3.6.1.4.1.171.10.105.2.1.1.2.1.4", "D-Link Port Duplex", "INTEGER"),
    ]
    
    for oid, description, value_type in dlink_interface_oids:
        try:
            count = 0
            print(f"\n{description}:")
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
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
                            if mib_manager:
                                decoded_value = mib_manager.decode_value(oid_str, value, value_type)
                                oid_name = mib_manager.get_oid_name(oid_str)
                                print(f"  {oid_name} = {decoded_value}")
                            else:
                                print(f"  {oid_str} = {str(value)}")
                            count += 1
                        else:
                            print(f"  ... (showing first 5 of {count} entries)")
                            break
                    if count >= 5:
                        break
            if count == 0:
                print("  No entries found")
        except Exception as e:
            print(f"  Exception: {e}")
    
    print()

def test_dlink_system_oids(switch_ip, snmp_community, mib_manager=None):
    """Test D-Link specific system OIDs"""
    print(f"=== D-Link System OIDs Test for {switch_ip} ===")
    
    # D-Link specific system OIDs
    dlink_system_oids = [
        ("1.3.6.1.4.1.171.10.105.2.1.1.3.1.1", "D-Link System Name", "OCTET STRING"),
        ("1.3.6.1.4.1.171.10.105.2.1.1.3.1.2", "D-Link System Version", "OCTET STRING"),
        ("1.3.6.1.4.1.171.10.105.2.1.1.3.1.3", "D-Link System Uptime", "TimeTicks"),
        ("1.3.6.1.4.1.171.10.105.2.1.1.3.1.4", "D-Link System Contact", "OCTET STRING"),
        ("1.3.6.1.4.1.171.10.105.2.1.1.3.1.5", "D-Link System Location", "OCTET STRING"),
    ]
    
    for oid, description, value_type in dlink_system_oids:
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

def test_dlink_private_oid_walk(switch_ip, snmp_community, mib_manager=None):
    """Walk D-Link private OID space"""
    print(f"=== D-Link Private OID Walk for {switch_ip} ===")
    
    # D-Link private OID base
    dlink_private_base = "1.3.6.1.4.1.171.11.105.2"
    
    try:
        count = 0
        max_results = 50  # Limit to 50 results
        
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity(dlink_private_base)),
            lexicographicMode=False):
            
            if errorIndication:
                print(f"Error indication: {errorIndication}")
                break
            elif errorStatus:
                print(f"Error status: {errorStatus}")
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    oid_str = str(oid)
                    value_str = str(value)
                    
                    if count < max_results:
                        if mib_manager:
                            oid_name = mib_manager.get_oid_name(oid_str)
                            print(f"{oid_name:<50} = {value_str}")
                        else:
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

def main():
    """Main function"""
    print("=== D-Link SNMP Test with MIB Support ===")
    print()
    
    # Initialize MIB Manager
    mib_manager = None
    if MIB_AVAILABLE:
        try:
            mib_manager = MIBManager()
            print("MIB Manager initialized successfully")
            print(f"Loaded {len(mib_manager.oid_mappings)} OID mappings")
        except Exception as e:
            print(f"Warning: Could not initialize MIB Manager: {e}")
            mib_manager = None
    else:
        print("Warning: MIB Manager not available - using basic SNMP")
    
    print()
    
    # Test D-Link switches from your network
    dlink_switches = [
        ("192.0.2.101", "B2-SW-1 (D-Link DES-3528P)"),
        ("192.0.2.102", "B2-SW-2 (D-Link DES-3200-28P)"),
    ]
    
    snmp_community = "public"
    
    for switch_ip, description in dlink_switches:
        print(f"{'='*80}")
        print(f"Testing: {description} ({switch_ip})")
        print(f"{'='*80}")
        
        # Test D-Link specific OIDs
        test_dlink_system_oids(switch_ip, snmp_community, mib_manager)
        test_dlink_interface_oids(switch_ip, snmp_community, mib_manager)
        test_dlink_vlan_oids(switch_ip, snmp_community, mib_manager)
        test_dlink_private_oid_walk(switch_ip, snmp_community, mib_manager)
        
        print(f"{'='*80}")
        print()
    
    print("D-Link SNMP test completed!")
    
    if mib_manager:
        print(f"\nMIB Manager Statistics:")
        print(f"  Loaded OID mappings: {len(mib_manager.oid_mappings)}")
        print(f"  D-Link MIBs loaded: {len([f for f in mib_manager.oid_mappings.values() if f['vendor'] == 'D-Link'])}")

if __name__ == "__main__":
    main()
