#!/usr/bin/env python3
"""
Simple SNMP Test Tool
Tests basic SNMP queries on switches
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

def test_basic_snmp(switch_ip, snmp_community):
    """Test basic SNMP queries"""
    print(f"=== Basic SNMP Test for {switch_ip} ===")
    print(f"SNMP Community: {snmp_community}")
    print()
    
    # Basic system information
    basic_oids = [
        ("1.3.6.1.2.1.1.1.0", "System Description"),
        ("1.3.6.1.2.1.1.2.0", "System Object ID"),
        ("1.3.6.1.2.1.1.3.0", "System Uptime"),
        ("1.3.6.1.2.1.1.4.0", "System Contact"),
        ("1.3.6.1.2.1.1.5.0", "System Name"),
        ("1.3.6.1.2.1.1.6.0", "System Location"),
    ]
    
    print("Basic System Information:")
    for oid, description in basic_oids:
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
                        print(f"  {description}: {str(value)}")
                break
        except Exception as e:
            print(f"  {description}: Exception - {e}")
    
    print()

def test_interface_info(switch_ip, snmp_community):
    """Test interface information"""
    print("Interface Information:")
    
    # Number of interfaces
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.2.1.0"))):
            
            if errorIndication:
                print(f"  Number of interfaces: Error - {errorIndication}")
            elif errorStatus:
                print(f"  Number of interfaces: Error - {errorStatus}")
            else:
                for varBind in varBinds:
                    oid_str, value = varBind
                    print(f"  Number of interfaces: {str(value)}")
            break
    except Exception as e:
        print(f"  Number of interfaces: Exception - {e}")
    
    # Interface descriptions (first 5)
    print("\n  Interface Descriptions (first 5):")
    try:
        count = 0
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.2.2.1.2")),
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
                    if count < 5:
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

def test_vlan_info(switch_ip, snmp_community):
    """Test VLAN information"""
    print("VLAN Information:")
    
    # Standard VLAN OIDs
    vlan_oids = [
        ("1.3.6.1.2.1.17.7.1.4.3.1.1", "Standard VLAN Index"),
        ("1.3.6.1.2.1.17.7.1.4.3.1.2", "Standard VLAN Name"),
        ("1.3.6.1.2.1.17.7.1.4.3.1.3", "Standard VLAN Status"),
    ]
    
    for oid, description in vlan_oids:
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
                        if count < 5:
                            print(f"    {oid_str} = {str(value)}")
                            count += 1
                        else:
                            print(f"    ... (showing first 5 of {count} VLANs)")
                            break
                    if count >= 5:
                        break
            if count == 0:
                print("    No VLANs found")
        except Exception as e:
            print(f"    Exception: {e}")
    
    print()

def test_arp_table(switch_ip, snmp_community):
    """Test ARP table information"""
    print("ARP Table Information:")
    
    try:
        count = 0
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.4.22.1.2")),  # ipNetToMediaPhysAddress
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
                    if count < 10:
                        print(f"  {oid_str} = {str(value)}")
                        count += 1
                    else:
                        print(f"  ... (showing first 10 of {count} ARP entries)")
                        break
                if count >= 10:
                    break
        if count == 0:
            print("  No ARP entries found")
    except Exception as e:
        print(f"  Exception: {e}")
    
    print()

def main():
    """Main function"""
    print("=== Simple SNMP Test Tool ===")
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
        
        # Test basic SNMP
        test_basic_snmp(switch_ip, snmp_community)
        
        # Test interface info
        test_interface_info(switch_ip, snmp_community)
        
        # Test VLAN info
        test_vlan_info(switch_ip, snmp_community)
        
        # Test ARP table
        test_arp_table(switch_ip, snmp_community)
        
        print(f"{'='*80}")
        print()
    
    print("Test completed!")

if __name__ == "__main__":
    main()
