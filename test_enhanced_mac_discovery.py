#!/usr/bin/env python3
"""
Test script for enhanced MAC discovery with ARP helpers
"""

import sys
import os
from mac_discovery import *

def test_enhanced_mac_discovery():
    """Test enhanced MAC discovery with ARP helpers"""
    print("=== Testing Enhanced MAC Discovery with ARP Helpers ===")
    
    # Test switch
    switch_ip = "192.0.2.113"
    snmp_community = "public"
    snmp_timeout = 2
    snmp_retries = 1
    
    print(f"\nTesting on {switch_ip}...")
    
    # Load OUI database
    oui_database = load_mac_oui_database()
    print(f"Loaded {len(oui_database)} OUI entries")
    
    # Discover MAC addresses
    mac_data = discover_mac_addresses(switch_ip, snmp_community, snmp_timeout, snmp_retries)
    print(f"Found {len(mac_data)} MAC addresses")
    
    # Get ARP table from the switch itself
    arp_table = get_arp_table(switch_ip, snmp_community, snmp_timeout, snmp_retries)
    print(f"Found {len(arp_table)} ARP entries on switch")
    
    # Test ARP helpers from config
    try:
        import configparser
        config = configparser.ConfigParser()
        config.read('config.ini')
        
        helpers_raw = config.get('SWITCH_IP_SCANNER', 'arp_helpers', fallback=None)
        if helpers_raw:
            helper_ips = [h.strip() for h in helpers_raw.split(',') if h.strip()]
            print(f"ARP helpers configured: {helper_ips}")
            
            for helper_ip in helper_ips:
                if helper_ip == switch_ip:
                    continue
                try:
                    print(f"  Getting ARP from helper {helper_ip}...")
                    helper_arp = get_arp_table(helper_ip, snmp_community, snmp_timeout, snmp_retries)
                    print(f"    Found {len(helper_arp)} ARP entries")
                    
                    # Merge ARP entries
                    for mac, info in helper_arp.items():
                        if mac not in arp_table:
                            arp_table[mac] = info
                    
                except Exception as e:
                    print(f"    Error getting ARP from {helper_ip}: {e}")
        else:
            print("No ARP helpers configured")
            
    except Exception as e:
        print(f"Error reading config: {e}")
    
    print(f"\nTotal ARP entries after merge: {len(arp_table)}")
    
    # Show first 10 MAC addresses with enhanced info
    print(f"\nFirst 10 MAC addresses with enhanced info:")
    count = 0
    for mac, info in mac_data.items():
        if count >= 10:
            break
            
        vendor = get_vendor_from_mac(mac, oui_database)
        arp_info = arp_table.get(mac, {})
        ip_addr = arp_info.get('ip_address', 'Unknown')
        
        print(f"  {mac} -> {info['port_name']} (Vendor: {vendor}, IP: {ip_addr})")
        count += 1
    
    # Test device hostname lookup for IPs we found
    print(f"\nTesting device hostname lookup:")
    ip_count = 0
    for mac, arp_info in arp_table.items():
        if ip_count >= 5:  # Test first 5 IPs
            break
        ip_addr = arp_info.get('ip_address')
        if ip_addr and ip_addr != 'Unknown':
            hostname = get_device_hostname(ip_addr, snmp_community, snmp_timeout, snmp_retries)
            print(f"  {ip_addr} -> {hostname}")
            ip_count += 1

if __name__ == "__main__":
    test_enhanced_mac_discovery()
