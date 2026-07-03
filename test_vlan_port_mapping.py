#!/usr/bin/env python3
"""
Test script for VLAN port mapping functionality
Tests the OIDs and helper functions before integrating into main code
"""

import sys
import os
from pysnmp.hlapi import *

def hex_to_ports(hexstring: str) -> list[int]:
    """
    Convert SNMP hex string (e.g. 'FFEFDEC000000000')
    into a list of port numbers where the bit is set.
    """
    hexstring = hexstring.strip()
    # Remove any 0x prefix if present
    if hexstring.lower().startswith("0x"):
        hexstring = hexstring[2:]

    ports = []
    port_num = 1

    # Process each byte (2 hex chars) left-to-right
    for i in range(0, len(hexstring), 2):
        byte = int(hexstring[i:i+2], 16)
        # Each byte has 8 bits, MSB = lowest port
        for bit in range(8):
            if byte & (1 << (7 - bit)):  # check each bit
                ports.append(port_num)
            port_num += 1
    return ports

def decode_vlan(vlan_id: int, egress_hex: str, untagged_hex: str):
    """
    Decode one VLAN entry into egress, untagged, tagged ports.
    """
    egress = set(hex_to_ports(egress_hex))
    untagged = set(hex_to_ports(untagged_hex))
    tagged = egress - untagged

    return {
        "vlan_id": vlan_id,
        "egress": sorted(egress),
        "untagged": sorted(untagged),
        "tagged": sorted(tagged),
    }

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
                    # Convert binary data to hex string for VLAN port mappings
                    if oid in ["1.3.6.1.2.1.17.7.1.4.3.1.2", "1.3.6.1.2.1.17.7.1.4.3.1.4"]:
                        # This is binary data, convert to hex
                        try:
                            if hasattr(value, 'asOctets'):
                                hex_value = value.asOctets().hex().upper()
                            elif hasattr(value, 'asNumbers'):
                                # Convert to bytes first
                                byte_data = bytes(value.asNumbers())
                                hex_value = byte_data.hex().upper()
                            else:
                                # The value is already a string representation of binary data
                                # Convert the string to bytes, then to hex
                                if isinstance(value, str):
                                    # Convert string to bytes using latin-1 encoding (preserves byte values)
                                    byte_data = value.encode('latin-1')
                                    hex_value = byte_data.hex().upper()
                                else:
                                    hex_value = bytes(value).hex().upper()
                            values[index] = hex_value
                        except Exception as e:
                            print(f"  Error converting to hex for {index}: {e}, value type: {type(value)}")
                            values[index] = str(value)
                    else:
                        values[index] = str(value)
        return values
    except Exception as e:
        print(f"Error getting SNMP walk for {oid}: {e}")
        return {}

def test_vlan_port_mapping(switch_ip, snmp_community="public", snmp_timeout=2, snmp_retries=1):
    """Test VLAN port mapping on a single switch"""
    print(f"\n=== Testing VLAN Port Mapping on {switch_ip} ===")
    
    # OIDs to test
    oids = {
        "vlan_names": "1.3.6.1.2.1.17.7.1.4.3.1.1",      # VLAN names
        "vlan_egress": "1.3.6.1.2.1.17.7.1.4.3.1.2",     # VLAN egress ports (hex)
        "vlan_untagged": "1.3.6.1.2.1.17.7.1.4.3.1.4",   # VLAN untagged ports (hex)
        "vlan_ports": "1.3.6.1.2.1.17.1.4.1.2",          # VLAN port mapping
        "if_names": "1.3.6.1.2.1.31.1.1.1.1"             # Interface names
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
            if name in ["vlan_egress", "vlan_untagged"]:
                print(f"  {index}: {value} (type: {type(value)}) - Length: {len(value)}")
            else:
                print(f"  {index}: {value} (type: {type(value)})")
            count += 1
        if len(values) > 5:
            print(f"  ... and {len(values) - 5} more entries")
    
    # Test VLAN decoding if we have the required data
    if data["vlan_names"] and data["vlan_egress"] and data["vlan_untagged"]:
        print(f"\n--- VLAN Decoding Test ---")
        
        # Find common VLAN IDs
        vlan_ids = set(data["vlan_names"].keys())
        egress_ids = set(data["vlan_egress"].keys())
        untagged_ids = set(data["vlan_untagged"].keys())
        
        common_vlans = vlan_ids.intersection(egress_ids).intersection(untagged_ids)
        print(f"Common VLAN IDs found: {sorted(common_vlans)}")
        
        # Test decoding for first few VLANs
        for vlan_id in sorted(common_vlans)[:3]:
            try:
                vlan_name = data["vlan_names"][vlan_id]
                egress_hex = data["vlan_egress"][vlan_id]
                untagged_hex = data["vlan_untagged"][vlan_id]
                
                print(f"\nVLAN {vlan_id} ({vlan_name}):")
                print(f"  Egress hex: {egress_hex[:50]}{'...' if len(egress_hex) > 50 else ''}")
                print(f"  Untagged hex: {untagged_hex[:50]}{'...' if len(untagged_hex) > 50 else ''}")
                print(f"  Egress hex repr: {repr(egress_hex[:20])}")
                print(f"  Untagged hex repr: {repr(untagged_hex[:20])}")
                
                # Test hex_to_ports function
                try:
                    # Convert the string to actual hex string
                    egress_hex_str = egress_hex.encode('latin-1').hex().upper()
                    untagged_hex_str = untagged_hex.encode('latin-1').hex().upper()
                    
                    print(f"  Egress hex string: {egress_hex_str[:50]}{'...' if len(egress_hex_str) > 50 else ''}")
                    print(f"  Untagged hex string: {untagged_hex_str[:50]}{'...' if len(untagged_hex_str) > 50 else ''}")
                    
                    egress_ports = hex_to_ports(egress_hex_str)
                    untagged_ports = hex_to_ports(untagged_hex_str)
                    print(f"  Egress ports: {egress_ports[:10]}{'...' if len(egress_ports) > 10 else ''}")
                    print(f"  Untagged ports: {untagged_ports[:10]}{'...' if len(untagged_ports) > 10 else ''}")
                    
                    # Test decode_vlan function
                    decoded = decode_vlan(int(vlan_id), egress_hex_str, untagged_hex_str)
                    print(f"  Decoded - Egress: {decoded['egress'][:10]}{'...' if len(decoded['egress']) > 10 else ''}")
                    print(f"  Decoded - Untagged: {decoded['untagged'][:10]}{'...' if len(decoded['untagged']) > 10 else ''}")
                    print(f"  Decoded - Tagged: {decoded['tagged'][:10]}{'...' if len(decoded['tagged']) > 10 else ''}")
                except Exception as e:
                    print(f"  Error in hex processing: {e}")
                
            except Exception as e:
                print(f"  Error decoding VLAN {vlan_id}: {e}")
    
    return data

def main():
    """Main test function"""
    print("=== VLAN Port Mapping Test Script ===")
    
    # Test with a few switches from the CSV
    test_switches = [
        "192.0.2.1",    # HP-CORE-SWITCH
        "192.0.2.111",  # IDF-G-2
        "192.0.2.118",  # IDF-L1-3
    ]
    
    for switch_ip in test_switches:
        try:
            data = test_vlan_port_mapping(switch_ip)
            print(f"\n{'='*60}")
        except Exception as e:
            print(f"Error testing {switch_ip}: {e}")
            print(f"\n{'='*60}")

if __name__ == "__main__":
    main()
