#!/usr/bin/env python3
"""
Test script for MAC address discovery functionality
Tests various OIDs to find MAC addresses on switch ports
"""

import sys
import os
from pysnmp.hlapi import *

def get_snmp_walk_values(switch_ip, snmp_community, snmp_timeout, snmp_retries, oid):
    """Get all values for an OID using SNMP walk - returns dict of index: value"""
    values = {}
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(), 
            CommunityData(snmp_community), 
            UdpTransportTarget((switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries), 
            ContextData(), 
            ObjectType(ObjectIdentity(oid)), 
            lexicographicMode=False
        ):
            if errorIndication or errorStatus:
                break
            for varBind in varBinds:
                oid, value = varBind
                oid_str = str(oid)
                oid_parts = oid_str.split('.')
                if len(oid_parts) > 0:
                    index = oid_parts[-1]
                    values[index] = str(value)
        return values
    except Exception as e:
        print(f"Error getting SNMP walk for {oid}: {e}")
        return {}

def test_mac_discovery(switch_ip, snmp_community="public", snmp_timeout=2, snmp_retries=1):
    """Test MAC address discovery on a single switch"""
    print(f"\n=== Testing MAC Discovery on {switch_ip} ===")
    
    # OIDs to test for MAC address discovery
    oids = {
        "if_index": "1.3.6.1.2.1.2.2.1.1",                    # Interface index
        "if_name": "1.3.6.1.2.1.31.1.1.1.1",                  # Interface names
        "if_phys_address": "1.3.6.1.2.1.2.2.1.6",             # Interface physical address (MAC)
        "dot1d_tp_fdb_address": "1.3.6.1.2.1.17.4.3.1.1",     # Bridge forwarding database address
        "dot1d_tp_fdb_port": "1.3.6.1.2.1.17.4.3.1.2",        # Bridge forwarding database port
        "dot1d_tp_fdb_status": "1.3.6.1.2.1.17.4.3.1.3",      # Bridge forwarding database status
        "dot1d_base_port_if_index": "1.3.6.1.2.1.17.1.4.1.2", # Bridge port to interface mapping
        "lldp_rem_sys_name": "1.0.8802.1.1.2.1.4.1.1.9",      # LLDP remote system name
        "lldp_rem_sys_desc": "1.0.8802.1.1.2.1.4.1.1.10",     # LLDP remote system description
        "lldp_rem_man_addr": "1.0.8802.1.1.2.1.4.1.1.8",      # LLDP remote management address
        "cdp_cache_device_id": "1.3.6.1.4.1.9.9.23.1.2.1.1.6", # CDP cache device ID
        "cdp_cache_platform": "1.3.6.1.4.1.9.9.23.1.2.1.1.8", # CDP cache platform
        "cdp_cache_port_id": "1.3.6.1.4.1.9.9.23.1.2.1.1.7",  # CDP cache port ID
    }
    
    # Get data for each OID
    data = {}
    for name, oid in oids.items():
        print(f"Getting {name} ({oid})...")
        data[name] = get_snmp_walk_values(switch_ip, snmp_community, snmp_timeout, snmp_retries, oid)
        print(f"  Found {len(data[name])} entries")
    
    # Display raw data for analysis
    print(f"\n--- Raw Data Analysis ---")
    for name, values in data.items():
        print(f"\n{name.upper()}:")
        count = 0
        for index, value in list(values.items())[:5]:  # Show first 5 entries
            print(f"  {index}: {value}")
            count += 1
        if len(values) > 5:
            print(f"  ... and {len(values) - 5} more entries")
    
    # Try to correlate MAC addresses with ports
    if data["dot1d_tp_fdb_address"] and data["dot1d_tp_fdb_port"] and data["dot1d_base_port_if_index"]:
        print(f"\n--- MAC Address to Port Mapping ---")
        
        # Create port mapping
        port_mapping = {}
        for port_index, if_index in data["dot1d_base_port_if_index"].items():
            port_mapping[port_index] = if_index
        
        # Map MAC addresses to ports
        mac_to_port = {}
        for mac_index, mac_address in data["dot1d_tp_fdb_address"].items():
            if mac_index in data["dot1d_tp_fdb_port"]:
                port_index = data["dot1d_tp_fdb_port"][mac_index]
                if port_index in port_mapping:
                    if_index = port_mapping[port_index]
                    if if_index in data["if_name"]:
                        port_name = data["if_name"][if_index]
                        mac_to_port[mac_address] = {
                            'port_name': port_name,
                            'if_index': if_index,
                            'port_index': port_index
                        }
        
        print(f"Found {len(mac_to_port)} MAC addresses mapped to ports:")
        for mac, info in list(mac_to_port.items())[:10]:  # Show first 10
            print(f"  {mac} -> {info['port_name']} (if_index: {info['if_index']})")
        if len(mac_to_port) > 10:
            print(f"  ... and {len(mac_to_port) - 10} more MAC addresses")
    
    # Check for LLDP data
    if data["lldp_rem_sys_name"]:
        print(f"\n--- LLDP Remote Systems ---")
        for index, sys_name in list(data["lldp_rem_sys_name"].items())[:5]:
            print(f"  {index}: {sys_name}")
        if len(data["lldp_rem_sys_name"]) > 5:
            print(f"  ... and {len(data['lldp_rem_sys_name']) - 5} more LLDP entries")
    
    # Check for CDP data
    if data["cdp_cache_device_id"]:
        print(f"\n--- CDP Cache ---")
        for index, device_id in list(data["cdp_cache_device_id"].items())[:5]:
            print(f"  {index}: {device_id}")
        if len(data["cdp_cache_device_id"]) > 5:
            print(f"  ... and {len(data['cdp_cache_device_id']) - 5} more CDP entries")
    
    return data

def main():
    """Main test function"""
    print("=== MAC Address Discovery Test Script ===")
    
    # Test with a few switches from the CSV
    test_switches = [
        "192.0.2.1",    # HP-CORE-SWITCH
        "192.0.2.111",  # IDF-G-2
        "192.0.2.118",  # IDF-L1-3
    ]
    
    for switch_ip in test_switches:
        try:
            data = test_mac_discovery(switch_ip)
            print(f"\n{'='*60}")
        except Exception as e:
            print(f"Error testing {switch_ip}: {e}")
            print(f"\n{'='*60}")

if __name__ == "__main__":
    main()
