#!/usr/bin/env python3
"""
Test Script for Switch IP Scanner
Tests the Switch IP Scanner functionality on a single switch
"""

import subprocess
import socket
import csv
import configparser
import os
import sys
import time
import ipaddress
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading

# SNMP imports
try:
    from pysnmp.hlapi import *
    SNMP_AVAILABLE = True
except ImportError:
    SNMP_AVAILABLE = False

def load_config():
    """Load configuration from config.ini"""
    config = configparser.ConfigParser()
    config_path = os.path.join(os.path.dirname(__file__), 'config.ini')
    
    if not os.path.exists(config_path):
        print(f"Error: Config file not found at {config_path}")
        sys.exit(1)
    
    config.read(config_path)
    return config

def ping_host(ip, timeout=1):
    """Ping a single host to check if it's alive"""
    try:
        result = subprocess.run(
            ['ping', '-n', '1', '-w', str(timeout * 1000), str(ip)],
            capture_output=True,
            text=True,
            timeout=timeout + 2
        )
        return result.returncode == 0
    except Exception:
        return False

def get_system_info(ip, snmp_community, snmp_timeout=2, snmp_retries=1):
    """Get system information via SNMP"""
    if not SNMP_AVAILABLE:
        return "SNMP not available", "SNMP not available", "SNMP not available"
    
    try:
        model = "Unknown"
        hostname = "Unknown"
        description = "No response"
        
        print(f"    Getting system description (sysDescr)...")
        # Get system description
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity('1.3.6.1.2.1.1.1.0'))):  # sysDescr
            
            if errorIndication:
                print(f"    Error getting sysDescr: {errorIndication}")
                break
            elif errorStatus:
                print(f"    Error getting sysDescr: {errorStatus}")
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    sys_descr = str(value)
                    description = sys_descr[:100]
                    print(f"    sysDescr: {sys_descr}")
                    
                    # Extract model information
                    if 'cisco' in sys_descr.lower():
                        if 'WS-' in sys_descr:
                            model = sys_descr.split('WS-')[1].split()[0] if 'WS-' in sys_descr else "Cisco Switch"
                        else:
                            model = "Cisco Switch"
                    elif 'hp' in sys_descr.lower() or 'hewlett' in sys_descr.lower():
                        model = "HP Switch"
                    elif 'juniper' in sys_descr.lower():
                        model = "Juniper Switch"
                    else:
                        model = sys_descr[:50] if len(sys_descr) > 50 else sys_descr
                    break
            break
        
        print(f"    Getting system name (sysName)...")
        # Get system name
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity('1.3.6.1.2.1.1.5.0'))):  # sysName
            
            if errorIndication:
                print(f"    Error getting sysName: {errorIndication}")
                break
            elif errorStatus:
                print(f"    Error getting sysName: {errorStatus}")
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    hostname = str(value)
                    print(f"    sysName: {hostname}")
                    break
            break
        
        return model, hostname, description
    except Exception as e:
        print(f"    Exception in get_system_info: {e}")
        return f"Error: {str(e)[:30]}", f"Error: {str(e)[:30]}", f"Error: {str(e)[:50]}"

def get_arp_table_from_switch(switch_ip, snmp_community, snmp_timeout=2, snmp_retries=1):
    """Get complete ARP table from a switch"""
    if not SNMP_AVAILABLE:
        return {}
    
    arp_table = {}
    try:
        print(f"    Getting ARP table (ipNetToMediaPhysAddress)...")
        # Walk the ipNetToMediaPhysAddress table
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity('1.3.6.1.2.1.4.22.1.2')),  # ipNetToMediaPhysAddress
            lexicographicMode=False):
            
            if errorIndication:
                print(f"    Error getting ARP table: {errorIndication}")
                break
            elif errorStatus:
                print(f"    Error getting ARP table: {errorStatus}")
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    oid_str = str(oid)
                    oid_parts = oid_str.split('.')
                    
                    if len(oid_parts) >= 4:
                        # Extract IP address from OID (last 4 parts)
                        ip_from_oid = '.'.join(oid_parts[-4:])
                        
                        # Get MAC address from value
                        mac_bytes = bytes(value)
                        if len(mac_bytes) == 6:
                            mac = ':'.join(f'{b:02x}' for b in mac_bytes)
                            arp_table[ip_from_oid] = mac.upper()
                            print(f"    ARP Entry: {ip_from_oid} -> {mac.upper()}")
                        else:
                            # Try string format
                            mac_str = str(value)
                            if len(mac_str) == 17 and mac_str.count(':') == 5:
                                arp_table[ip_from_oid] = mac_str.upper()
                                print(f"    ARP Entry: {ip_from_oid} -> {mac_str.upper()}")
    except Exception as e:
        print(f"    Exception getting ARP table: {e}")
    
    return arp_table

def get_lldp_neighbors(switch_ip, snmp_community, snmp_timeout=2, snmp_retries=1):
    """Get LLDP neighbors from a switch"""
    if not SNMP_AVAILABLE:
        return {}
    
    neighbors = {}
    try:
        print(f"    Getting LLDP neighbors (lldpRemSysName)...")
        # Walk the LLDP remote system name table
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity('1.0.8802.1.1.2.1.4.1.1.9')),  # lldpRemSysName
            lexicographicMode=False):
            
            if errorIndication:
                print(f"    Error getting LLDP neighbors: {errorIndication}")
                break
            elif errorStatus:
                print(f"    Error getting LLDP neighbors: {errorStatus}")
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    oid_str = str(oid)
                    neighbor_name = str(value)
                    
                    # Extract interface and neighbor info from OID
                    # OID format: 1.0.8802.1.1.2.1.4.1.1.9.timeMark.localPortNum.remoteIndex
                    oid_parts = oid_str.split('.')
                    if len(oid_parts) >= 2:
                        if_index = oid_parts[-2]  # Interface index
                        neighbors[if_index] = neighbor_name
                        print(f"    LLDP Neighbor: Port {if_index} -> {neighbor_name}")
    except Exception as e:
        print(f"    Exception getting LLDP neighbors: {e}")
    
    return neighbors

def test_single_switch(switch_ip, snmp_community, snmp_timeout, snmp_retries):
    """Test Switch IP Scanner functionality on a single switch"""
    print(f"=== Testing Switch IP Scanner on {switch_ip} ===")
    print()
    
    # Test 1: Ping test
    print(f"1. Testing ping connectivity to {switch_ip}...")
    is_alive = ping_host(switch_ip, timeout=2)
    print(f"   Ping result: {'SUCCESS' if is_alive else 'FAILED'}")
    print()
    
    if not is_alive:
        print("   Switch is not reachable via ping. Stopping test.")
        return
    
    # Test 2: System information via SNMP
    print(f"2. Testing SNMP system information on {switch_ip}...")
    model, hostname, description = get_system_info(switch_ip, snmp_community, snmp_timeout, snmp_retries)
    print(f"   Model: {model}")
    print(f"   Hostname: {hostname}")
    print(f"   Description: {description}")
    print()
    
    # Test 3: ARP table retrieval
    print(f"3. Testing ARP table retrieval from {switch_ip}...")
    arp_table = get_arp_table_from_switch(switch_ip, snmp_community, snmp_timeout, snmp_retries)
    print(f"   Found {len(arp_table)} ARP entries")
    if arp_table:
        print("   Sample ARP entries:")
        for i, (ip, mac) in enumerate(list(arp_table.items())[:5]):
            print(f"     {ip} -> {mac}")
        if len(arp_table) > 5:
            print(f"     ... and {len(arp_table) - 5} more entries")
    print()
    
    # Test 4: LLDP neighbors
    print(f"4. Testing LLDP neighbor discovery on {switch_ip}...")
    lldp_neighbors = get_lldp_neighbors(switch_ip, snmp_community, snmp_timeout, snmp_retries)
    print(f"   Found {len(lldp_neighbors)} LLDP neighbors")
    if lldp_neighbors:
        print("   LLDP neighbors:")
        for port, neighbor in lldp_neighbors.items():
            print(f"     Port {port} -> {neighbor}")
    print()
    
    # Test 5: Test specific OIDs individually
    print(f"5. Testing individual OIDs on {switch_ip}...")
    
    oids_to_test = {
        '1.3.6.1.2.1.1.1.0': 'sysDescr (System Description)',
        '1.3.6.1.2.1.1.5.0': 'sysName (System Name)',
        '1.3.6.1.2.1.1.4.0': 'sysContact (System Contact)',
        '1.3.6.1.2.1.1.6.0': 'sysLocation (System Location)',
        '1.3.6.1.2.1.1.7.0': 'sysServices (System Services)',
        '1.3.6.1.2.1.1.3.0': 'sysUpTime (System Uptime)',
    }
    
    for oid, description in oids_to_test.items():
        try:
            print(f"   Testing {oid} ({description})...")
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries),
                ContextData(),
                ObjectType(ObjectIdentity(oid))):
                
                if errorIndication:
                    print(f"     Error: {errorIndication}")
                elif errorStatus:
                    print(f"     Error: {errorStatus}")
                else:
                    for varBind in varBinds:
                        oid, value = varBind
                        value_str = str(value)
                        print(f"     Value: {value_str[:100]}{'...' if len(value_str) > 100 else ''}")
                break
        except Exception as e:
            print(f"     Exception: {e}")
    
    print()
    print("=== Test Summary ===")
    print(f"Switch IP: {switch_ip}")
    print(f"Ping: {'✓' if is_alive else '✗'}")
    print(f"SNMP System Info: {'✓' if model != 'Unknown' and not model.startswith('Error') else '✗'}")
    print(f"ARP Table: {'✓' if arp_table else '✗'} ({len(arp_table)} entries)")
    print(f"LLDP Neighbors: {'✓' if lldp_neighbors else '✗'} ({len(lldp_neighbors)} neighbors)")
    print()

def main():
    """Main function"""
    print("=== Switch IP Scanner Test Script ===")
    print("Testing Switch IP Scanner functionality on a single switch")
    print()
    
    if not SNMP_AVAILABLE:
        print("ERROR: pysnmp not available. SNMP features will not work.")
        print("Install with: pip install pysnmp")
        return
    
    # Load configuration
    config = load_config()
    
    # Get settings from config
    snmp_community = config.get('SWITCH_IP_SCANNER', 'snmp_community')
    snmp_timeout = config.getint('SWITCH_IP_SCANNER', 'snmp_timeout')
    snmp_retries = config.getint('SWITCH_IP_SCANNER', 'snmp_retries')
    
    # Test switch IP (using core switch from config)
    test_switch_ip = config.get('SWITCH_IP_SCANNER', 'core_switch_ip')
    
    print(f"Configuration:")
    print(f"  Test Switch IP: {test_switch_ip}")
    print(f"  SNMP Community: {snmp_community}")
    print(f"  SNMP Timeout: {snmp_timeout}s")
    print(f"  SNMP Retries: {snmp_retries}")
    print()
    
    # Run the test
    test_single_switch(test_switch_ip, snmp_community, snmp_timeout, snmp_retries)
    
    print("Test completed!")
    input("Press any key to continue...")

if __name__ == "__main__":
    main()
