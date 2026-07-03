#!/usr/bin/env python3
"""
Switch IP Scanner Tool
Scans a VLAN IP range, finds live IPs, and resolves MAC addresses, model numbers, and hostnames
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
    
    # Try to find config.ini in the same directory as the executable
    if getattr(sys, 'frozen', False):
        # Running as compiled executable
        config_path = os.path.join(os.path.dirname(sys.executable), 'config.ini')
    else:
        # Running as script
        config_path = os.path.join(os.path.dirname(__file__), 'config.ini')
    
    if not os.path.exists(config_path):
        print(f"Error: Config file not found at {config_path}")
        print("Please ensure config.ini is in the same directory as the executable.")
        sys.exit(1)
    
    config.read(config_path)
    return config

def find_latest_vendor_oid_csv():
    """Find the latest Vendor OID CSV file"""
    # Try to find the results directory
    if getattr(sys, 'frozen', False):
        # Running as compiled executable
        base_dir = os.path.dirname(sys.executable)
    else:
        # Running as script
        base_dir = os.path.dirname(__file__)
    
    results_dir = os.path.join(base_dir, 'results', 'Vendor OIDs')
    
    if not os.path.exists(results_dir):
        print(f"Warning: Vendor OIDs directory not found at {results_dir}")
        return None
    
    # Find all CSV files in the directory
    csv_files = [f for f in os.listdir(results_dir) if f.endswith('.csv')]
    
    if not csv_files:
        print(f"Warning: No CSV files found in {results_dir}")
        return None
    
    # Sort by modification time (newest first)
    csv_files.sort(key=lambda x: os.path.getmtime(os.path.join(results_dir, x)), reverse=True)
    
    latest_csv = os.path.join(results_dir, csv_files[0])
    print(f"Using latest Vendor OID CSV: {csv_files[0]}")
    return latest_csv

def load_vendor_oid_mapping(csv_path):
    """Load vendor OID mapping from CSV file"""
    vendor_oid_map = {}
    
    try:
        with open(csv_path, 'r', encoding='utf-8') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                pen = row.get('PEN', '').strip()
                vendor_name = row.get('Vendor Name', '').strip()
                
                if pen and vendor_name:
                    # Create a mapping from vendor name to PEN
                    vendor_oid_map[vendor_name.lower()] = pen
                    
                    # Also try partial matches for common vendor names
                    if 'cisco' in vendor_name.lower():
                        vendor_oid_map['cisco'] = pen
                    elif 'hp' in vendor_name.lower() or 'hewlett' in vendor_name.lower():
                        vendor_oid_map['hp'] = pen
                        vendor_oid_map['hewlett'] = pen
                    elif 'aruba' in vendor_name.lower():
                        vendor_oid_map['aruba'] = pen
                    elif 'dell' in vendor_name.lower():
                        vendor_oid_map['dell'] = pen
                    elif 'netgear' in vendor_name.lower():
                        vendor_oid_map['netgear'] = pen
                    elif 'juniper' in vendor_name.lower():
                        vendor_oid_map['juniper'] = pen
                    elif 'brocade' in vendor_name.lower():
                        vendor_oid_map['brocade'] = pen
                    elif 'extreme' in vendor_name.lower():
                        vendor_oid_map['extreme'] = pen
                    elif 'fortinet' in vendor_name.lower():
                        vendor_oid_map['fortinet'] = pen
                    elif 'sonicwall' in vendor_name.lower():
                        vendor_oid_map['sonicwall'] = pen
                        
    except Exception as e:
        print(f"Warning: Error loading vendor OID mapping: {e}")
    
    return vendor_oid_map

def get_switch_oid(switch_model, vendor_oid_map):
    """Get the OID for a switch based on its model"""
    if not switch_model or not vendor_oid_map:
        return "Unknown"
    
    model_lower = switch_model.lower()
    
    # Try exact matches first
    for vendor, oid in vendor_oid_map.items():
        if vendor in model_lower:
            return oid
    
    # Try partial matches for common patterns
    if 'cisco' in model_lower:
        return vendor_oid_map.get('cisco', 'Unknown')
    elif 'hp' in model_lower or 'hewlett' in model_lower:
        return vendor_oid_map.get('hp', 'Unknown')
    elif 'aruba' in model_lower:
        return vendor_oid_map.get('aruba', 'Unknown')
    elif 'dell' in model_lower:
        return vendor_oid_map.get('dell', 'Unknown')
    elif 'netgear' in model_lower:
        return vendor_oid_map.get('netgear', 'Unknown')
    elif 'juniper' in model_lower:
        return vendor_oid_map.get('juniper', 'Unknown')
    elif 'brocade' in model_lower:
        return vendor_oid_map.get('brocade', 'Unknown')
    elif 'extreme' in model_lower:
        return vendor_oid_map.get('extreme', 'Unknown')
    elif 'fortinet' in model_lower:
        return vendor_oid_map.get('fortinet', 'Unknown')
    elif 'sonicwall' in model_lower:
        return vendor_oid_map.get('sonicwall', 'Unknown')
    
    return "Unknown"

def convert_uptime_to_readable(uptime_centiseconds):
    """Convert SNMP uptime (in centiseconds) to readable format (days, hours, minutes, seconds)"""
    if not uptime_centiseconds or uptime_centiseconds == 0:
        return "0 days, 0 hours, 0 minutes, 0 seconds"
    
    # Convert centiseconds to seconds
    uptime_seconds = uptime_centiseconds // 100
    
    days = uptime_seconds // 86400
    hours = (uptime_seconds % 86400) // 3600
    minutes = (uptime_seconds % 3600) // 60
    seconds = uptime_seconds % 60
    
    return f"{days} days, {hours} hours, {minutes} minutes, {seconds} seconds"

def interpret_sys_services(services_value):
    """Interpret sysServices value to determine OSI layers and device type"""
    if not services_value or services_value == 0:
        return "Unknown", "No services"
    
    try:
        services_int = int(services_value)
    except (ValueError, TypeError):
        return "Unknown", f"Invalid value: {services_value}"
    
    # OSI layer mapping
    layer_mapping = {
        1: "Layer 1 - Physical (Repeater/Hub)",
        2: "Layer 2 - Data Link (Switch/Bridge)", 
        4: "Layer 3 - Network (Router)",
        8: "Layer 4 - Transport",
        16: "Layer 5 - Session",
        32: "Layer 6 - Presentation", 
        64: "Layer 7 - Application"
    }
    
    # Find which layers are enabled
    enabled_layers = []
    for bit_value, layer_name in layer_mapping.items():
        if services_int & bit_value:
            enabled_layers.append(f"{bit_value} ({layer_name})")
    
    # Determine device type based on enabled layers
    device_type = "Unknown"
    if services_int & 4 and services_int & 2:  # L3 + L2
        device_type = "Layer 3 Switch/Router"
    elif services_int & 2:  # L2 only
        device_type = "Layer 2 Switch/Bridge"
    elif services_int & 4:  # L3 only
        device_type = "Router"
    elif services_int & 1:  # L1 only
        device_type = "Repeater/Hub"
    elif services_int & 64:  # L7
        device_type = "Application Server"
    
    # Create interpretation string
    interpretation = f"Value: {services_int} → " + " + ".join([layer.split()[0] for layer in enabled_layers])
    
    return device_type, interpretation

def ping_host(ip, timeout=1):
    """Ping a single host to check if it's alive"""
    try:
        # Use ping command with timeout
        result = subprocess.run(
            ['ping', '-n', '1', '-w', str(timeout * 1000), str(ip)],
            capture_output=True,
            text=True,
            timeout=timeout + 2
        )
        return result.returncode == 0
    except Exception:
        return False

def get_mac_address(ip, core_switch_ip, snmp_community, snmp_timeout=2, snmp_retries=1, mac_oid="1.3.6.1.2.1.4.22.1.2"):
    """Get MAC address using SNMP from core switch ARP table"""
    if not SNMP_AVAILABLE:
        return "SNMP not available"
    
    try:
        # Method 1: Try to get MAC using ipNetToMediaPhysAddress table
        # Walk the table to find MAC for our IP
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((core_switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(mac_oid)),  # ipNetToMediaPhysAddress
            lexicographicMode=False):
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    oid_str = str(oid)
                    
                    # The OID format is: 1.3.6.1.2.1.4.22.1.2.ifIndex.ipAddress
                    # We need to extract the IP address from the OID
                    oid_parts = oid_str.split('.')
                    if len(oid_parts) >= 4:
                        # Extract IP address from OID (last 4 parts)
                        ip_from_oid = '.'.join(oid_parts[-4:])
                        
                        # Check if this OID entry matches our target IP
                        if ip_from_oid == ip:
                            # The value should contain the MAC address
                            mac_bytes = bytes(value)
                            if len(mac_bytes) == 6:
                                mac = ':'.join(f'{b:02x}' for b in mac_bytes)
                                return mac.upper()
                            else:
                                # Try to parse MAC from string format
                                mac_str = str(value)
                                if len(mac_str) == 17 and mac_str.count(':') == 5:
                                    return mac_str.upper()
        
        # Method 2: Try alternative approach using ipNetToMediaNetAddress
        # This OID contains the IP addresses, we'll correlate with MAC addresses
        ip_oid = "1.3.6.1.2.1.4.22.1.3"  # ipNetToMediaNetAddress
        mac_addresses = {}
        ip_addresses = {}
        
        # First, collect all IP addresses and their corresponding MACs
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((core_switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(ip_oid)),  # ipNetToMediaNetAddress
            lexicographicMode=False):
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    oid_str = str(oid)
                    oid_parts = oid_str.split('.')
                    if len(oid_parts) >= 4:
                        ip_from_oid = '.'.join(oid_parts[-4:])
                        ip_addresses[oid_str] = ip_from_oid
        
        # Now get MAC addresses and correlate
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((core_switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(mac_oid)),  # ipNetToMediaPhysAddress
            lexicographicMode=False):
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    oid_str = str(oid)
                    oid_parts = oid_str.split('.')
                    if len(oid_parts) >= 4:
                        ip_from_oid = '.'.join(oid_parts[-4:])
                        if ip_from_oid in ip_addresses.values():
                            mac_bytes = bytes(value)
                            if len(mac_bytes) == 6:
                                mac = ':'.join(f'{b:02x}' for b in mac_bytes)
                                mac_addresses[ip_from_oid] = mac.upper()
        
        # Return MAC for our target IP
        if ip in mac_addresses:
            return mac_addresses[ip]
        
        return "Not found"
    except Exception as e:
        return f"Error: {str(e)[:50]}"

def get_hostname(ip):
    """Get hostname using reverse DNS lookup"""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except Exception:
        return "Unknown"

def get_lldp_neighbors(switch_ip, snmp_community, snmp_timeout=2, snmp_retries=1, lldp_rem_sys_name_oid="1.0.8802.1.1.2.1.4.1.1.9"):
    """Get LLDP neighbors from a switch"""
    if not SNMP_AVAILABLE:
        return {}
    
    neighbors = {}
    try:
        # Walk the LLDP remote system name table
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(lldp_rem_sys_name_oid)),
            lexicographicMode=False):
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    oid_str = str(oid)
                    neighbor_name = str(value)
                    
                    # Extract interface and neighbor info from OID
                    # OID format: 1.0.8802.1.1.2.1.4.1.1.9.ifIndex.timeMark
                    oid_parts = oid_str.split('.')
                    if len(oid_parts) >= 2:
                        if_index = oid_parts[-2]  # Interface index
                        neighbors[if_index] = neighbor_name
    except Exception as e:
        print(f"    LLDP Error on {switch_ip}: {str(e)[:50]}")
    
    return neighbors

def get_arp_table_from_switch(switch_ip, snmp_community, snmp_timeout=2, snmp_retries=1, mac_oid="1.3.6.1.2.1.4.22.1.2"):
    """Get complete ARP table from a switch"""
    if not SNMP_AVAILABLE:
        return {}
    
    arp_table = {}
    try:
        # Walk the ipNetToMediaPhysAddress table
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(mac_oid)),
            lexicographicMode=False):
            
            if errorIndication:
                break
            elif errorStatus:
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
                        else:
                            # Try string format
                            mac_str = str(value)
                            if len(mac_str) == 17 and mac_str.count(':') == 5:
                                arp_table[ip_from_oid] = mac_str.upper()
    except Exception as e:
        print(f"    ARP Error on {switch_ip}: {str(e)[:50]}")
    
    return arp_table

def discover_network_topology(core_switch_ip, distribution_switches, snmp_community, snmp_timeout, snmp_retries, mac_oid):
    """Discover complete network topology using hierarchical LLDP scanning"""
    print("Discovering network topology using hierarchical LLDP scanning...")
    
    all_arp_tables = {}
    all_lldp_neighbors = {}
    discovered_switches = set()
    
    # Level 1: Scan core switch
    print(f"\nLevel 1: Scanning core switch {core_switch_ip}")
    print("  Getting ARP table...")
    core_arp_table = get_arp_table_from_switch(core_switch_ip, snmp_community, snmp_timeout, snmp_retries, mac_oid)
    if core_arp_table:
        all_arp_tables[core_switch_ip] = core_arp_table
        print(f"    Found {len(core_arp_table)} ARP entries")
    
    print("  Getting LLDP neighbors...")
    core_lldp_neighbors = get_lldp_neighbors(core_switch_ip, snmp_community, snmp_timeout, snmp_retries)
    if core_lldp_neighbors:
        all_lldp_neighbors[core_switch_ip] = core_lldp_neighbors
        print(f"    Found {len(core_lldp_neighbors)} LLDP neighbors")
        print(f"    Neighbors: {list(core_lldp_neighbors.values())}")
    
    discovered_switches.add(core_switch_ip)
    
    # Level 2: Scan distribution switches
    print(f"\nLevel 2: Scanning {len(distribution_switches)} distribution switches")
    for switch_ip in distribution_switches:
        if switch_ip not in discovered_switches:
            print(f"  Scanning distribution switch {switch_ip}...")
            
            # Get ARP table
            arp_table = get_arp_table_from_switch(switch_ip, snmp_community, snmp_timeout, snmp_retries, mac_oid)
            if arp_table:
                all_arp_tables[switch_ip] = arp_table
                print(f"    Found {len(arp_table)} ARP entries")
            
            # Get LLDP neighbors (edge switches)
            lldp_neighbors = get_lldp_neighbors(switch_ip, snmp_community, snmp_timeout, snmp_retries)
            if lldp_neighbors:
                all_lldp_neighbors[switch_ip] = lldp_neighbors
                print(f"    Found {len(lldp_neighbors)} LLDP neighbors (edge switches)")
                print(f"    Edge switches: {list(lldp_neighbors.values())}")
            
            discovered_switches.add(switch_ip)
    
    # Level 3: Try to identify and scan edge switches from LLDP data
    # This is where we would correlate LLDP neighbor names with IP addresses
    # For now, we'll scan any additional switches that might be edge switches
    print(f"\nLevel 3: Identifying edge switches from LLDP data...")
    edge_switches_found = 0
    
    # Look for potential edge switches in the IP range that weren't already scanned
    # This is a simplified approach - in a real implementation, you'd correlate
    # LLDP neighbor names with actual IP addresses
    
    print(f"\nDiscovered {len(discovered_switches)} switches total")
    print(f"Total ARP entries across all switches: {sum(len(table) for table in all_arp_tables.values())}")
    
    return all_arp_tables, all_lldp_neighbors, discovered_switches

def get_system_info(ip, snmp_community, snmp_timeout=2, snmp_retries=1, sys_descr_oid="1.3.6.1.2.1.1.1.0", sys_name_oid="1.3.6.1.2.1.1.5.0", sys_uptime_oid="1.3.6.1.2.1.1.3.0", sys_services_oid="1.3.6.1.2.1.1.7.0"):
    """Get system information via SNMP including uptime and sysServices"""
    if not SNMP_AVAILABLE:
        return "SNMP not available", "SNMP not available", "SNMP not available", "SNMP not available", "SNMP not available", "SNMP not available"
    
    try:
        # Get system description (model info) and system name (hostname)
        model = "Unknown"
        hostname = "Unknown"
        description = "No response"
        uptime = "Unknown"
        device_type = "Unknown"
        sys_services = "Unknown"
        
        # Get system description using getCmd instead of nextCmd
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(sys_descr_oid))):  # sysDescr
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    sys_descr = str(value)
                    description = sys_descr[:100]
                    
                    # Extract model information
                    if 'cisco' in sys_descr.lower():
                        # Try to extract model from description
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
        
        # Get system name (hostname) using getCmd
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(sys_name_oid))):  # sysName
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    hostname = str(value)
                    break
            break
        
        # Get system uptime using getCmd
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(sys_uptime_oid))):  # sysUpTime
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    uptime_centiseconds = int(value)
                    uptime = convert_uptime_to_readable(uptime_centiseconds)
                    break
            break
        
        # Get system services using getCmd
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(sys_services_oid))):  # sysServices
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid, value = varBind
                    sys_services = str(value)
                    device_type, _ = interpret_sys_services(value)
                    break
            break
        
        return model, hostname, description, uptime, device_type, sys_services
    except Exception as e:
        return f"Error: {str(e)[:30]}", f"Error: {str(e)[:30]}", f"Error: {str(e)[:50]}", f"Error: {str(e)[:30]}", f"Error: {str(e)[:30]}", f"Error: {str(e)[:30]}"

def scan_ip_range(ip_range, core_switch_ip, distribution_switches, snmp_community, snmp_timeout, snmp_retries, ping_timeout, max_workers, sys_descr_oid, sys_name_oid, sys_uptime_oid, sys_services_oid, mac_oid, vendor_oid_map):
    """Scan IP range and collect information"""
    print(f"Scanning IP range: {ip_range}")
    
    # Parse IP range
    if '-' in ip_range:
        start_ip, end_ip = ip_range.split('-')
        start_ip = ipaddress.IPv4Address(start_ip.strip())
        end_ip = ipaddress.IPv4Address(end_ip.strip())
        
        # Generate list of individual IPs in the range
        ip_list = []
        current_ip = start_ip
        while current_ip <= end_ip:
            ip_list.append(str(current_ip))
            current_ip += 1
    else:
        # Single IP or CIDR
        ip_list = [str(ip) for ip in ipaddress.IPv4Network(ip_range, strict=False)]
    
    print(f"Total IPs to scan: {len(ip_list)}")
    print(f"Using {max_workers} workers for ping scan...")
    print()
    
    # First, ping all IPs to find live ones
    live_ips = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ip = {executor.submit(ping_host, ip, ping_timeout): ip for ip in ip_list}
        
        for i, future in enumerate(as_completed(future_to_ip), 1):
            ip = future_to_ip[future]
            try:
                is_alive = future.result()
                if is_alive:
                    live_ips.append(ip)
                    print(f"[{i}/{len(ip_list)}] {ip} - LIVE")
                else:
                    print(f"[{i}/{len(ip_list)}] {ip} - No response")
            except Exception as e:
                print(f"[{i}/{len(ip_list)}] {ip} - Error: {e}")
    
    # Sort live IPs numerically
    live_ips.sort(key=lambda ip: ipaddress.IPv4Address(ip))
    
    print(f"\nFound {len(live_ips)} live IPs")
    
    # Discover complete network topology using hierarchical LLDP scanning
    all_arp_tables, all_lldp_neighbors, discovered_switches = discover_network_topology(
        core_switch_ip, distribution_switches, snmp_community, snmp_timeout, snmp_retries, mac_oid
    )
    
    print("\nGathering detailed information...")
    print()
    
    # Now gather detailed information for live IPs
    results = []
    for i, ip in enumerate(live_ips, 1):
        print(f"[{i}/{len(live_ips)}] Processing {ip}...")
        
        # Get hostname via SNMP first, then DNS fallback
        model, snmp_hostname, description, uptime, device_type, sys_services = get_system_info(ip, snmp_community, snmp_timeout, snmp_retries, sys_descr_oid, sys_name_oid, sys_uptime_oid, sys_services_oid)
        
        # Use SNMP hostname if available, otherwise try DNS
        if snmp_hostname and snmp_hostname != "Unknown" and not snmp_hostname.startswith("Error"):
            hostname = snmp_hostname
        else:
            hostname = get_hostname(ip)
        
        # Try to find MAC address from all ARP tables (core + distribution switches)
        mac_address = "Not found"
        found_switch = "None"
        
        for switch_ip, arp_table in all_arp_tables.items():
            if ip in arp_table:
                mac_address = arp_table[ip]
                found_switch = switch_ip
                break
        
        # If not found in ARP tables, try the original method from core switch
        if mac_address == "Not found":
            mac_address = get_mac_address(ip, core_switch_ip, snmp_community, snmp_timeout, snmp_retries, mac_oid)
            if mac_address != "Not found":
                found_switch = core_switch_ip
        
        # Get OID for this switch based on model
        switch_oid = get_switch_oid(model, vendor_oid_map)
        
        result = {
            'IP Address': ip,
            'Hostname': hostname,
            'MAC Address': mac_address,
            'Model': model,
            'Description': description,
            'Uptime': uptime,
            'Device Type': device_type,
            'SysServices': sys_services,
            'Found_On_Switch': found_switch,
            'Status': 'Live'
        }
        results.append(result)
        
        print(f"  Hostname: {hostname}")
        print(f"  MAC: {mac_address} (from {found_switch})")
        print(f"  Model: {model}")
        print(f"  Uptime: {uptime}")
        print(f"  Device Type: {device_type}")
        print(f"  SysServices: {sys_services}")
        print()
    
    return results

def save_to_csv(results, output_path):
    """Save scan results to CSV file"""
    if not results:
        print("No results to save")
        return
    
    try:
        print(f"Saving {len(results)} results to CSV file...")
        with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['IP Address', 'Hostname', 'MAC Address', 'Model', 'Description', 'Uptime', 'Device Type', 'SysServices', 'Found_On_Switch', 'Status']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            for result in results:
                writer.writerow(result)
        
        print(f"Successfully saved {len(results)} results to {output_path}")
    except Exception as e:
        print(f"Error saving CSV file: {e}")
        sys.exit(1)

def main():
    """Main function"""
    print("=== Switch IP Scanner Tool ===")
    print("Scans VLAN IP range and resolves MAC addresses, model numbers, and hostnames")
    print()
    
    if not SNMP_AVAILABLE:
        print("WARNING: pysnmp not available. SNMP features will be disabled.")
        print("Install with: pip install pysnmp")
        print()
    
    # Load configuration
    config = load_config()
    
    # Get settings from config
    ip_range = config.get('SWITCH_IP_SCANNER', 'vlan_ip_range')
    core_switch_ip = config.get('SWITCH_IP_SCANNER', 'core_switch_ip')
    snmp_community = config.get('SWITCH_IP_SCANNER', 'snmp_community')
    snmp_timeout = config.getint('SWITCH_IP_SCANNER', 'snmp_timeout')
    snmp_retries = config.getint('SWITCH_IP_SCANNER', 'snmp_retries')
    ping_timeout = config.getint('SWITCH_IP_SCANNER', 'ping_timeout')
    max_workers = config.getint('SWITCH_IP_SCANNER', 'max_workers')
    output_prefix = config.get('SWITCH_IP_SCANNER', 'output_filename_prefix')
    timestamp_format = config.get('OUTPUT_FORMATS', 'timestamp_format')
    
    # Get distribution switches
    distribution_switches_str = config.get('SWITCH_IP_SCANNER', 'distribution_switches', fallback='')
    distribution_switches = [ip.strip() for ip in distribution_switches_str.split(',') if ip.strip()] if distribution_switches_str else []
    
    # Get SNMP OIDs
    sys_descr_oid = config.get('SWITCH_IP_SCANNER', 'oid_sys_descr')
    sys_name_oid = config.get('SWITCH_IP_SCANNER', 'oid_sys_name')
    sys_uptime_oid = config.get('SWITCH_IP_SCANNER', 'oid_sys_uptime')
    sys_services_oid = config.get('SWITCH_IP_SCANNER', 'oid_sys_services')
    mac_oid = config.get('SWITCH_IP_SCANNER', 'oid_ip_net_to_media_phys_address')
    
    # Load vendor OID mapping
    print("Loading vendor OID mapping...")
    vendor_oid_csv = find_latest_vendor_oid_csv()
    vendor_oid_map = {}
    if vendor_oid_csv:
        vendor_oid_map = load_vendor_oid_mapping(vendor_oid_csv)
        print(f"Loaded {len(vendor_oid_map)} vendor OID mappings")
    else:
        print("Warning: No vendor OID CSV found. OID column will show 'Unknown'")
    
    # Create output folder structure
    base_output_folder = config.get('GENERAL', 'output_folder', fallback='results')
    switch_scanner_folder = os.path.join(base_output_folder, 'Switch IP Scanner')
    
    if not os.path.exists(switch_scanner_folder):
        print(f"Creating output directory: {switch_scanner_folder}")
        os.makedirs(switch_scanner_folder)
    
    # Generate timestamp
    timestamp = datetime.now().strftime(timestamp_format)
    output_filename = f"{output_prefix}-{timestamp}.csv"
    output_path = os.path.join(switch_scanner_folder, output_filename)
    
    print(f"Configuration:")
    print(f"  IP Range: {ip_range}")
    print(f"  Core Switch IP: {core_switch_ip}")
    print(f"  Distribution Switches: {len(distribution_switches)} switches")
    if distribution_switches:
        print(f"    {', '.join(distribution_switches[:5])}{'...' if len(distribution_switches) > 5 else ''}")
    print(f"  SNMP Community: {snmp_community}")
    print(f"  Max Workers: {max_workers}")
    print(f"  Output file: {output_path}")
    print()
    
    # Start scanning
    start_time = time.time()
    results = scan_ip_range(ip_range, core_switch_ip, distribution_switches, snmp_community, snmp_timeout, snmp_retries, ping_timeout, max_workers, sys_descr_oid, sys_name_oid, sys_uptime_oid, sys_services_oid, mac_oid, vendor_oid_map)
    scan_time = time.time() - start_time
    
    # Save results
    save_to_csv(results, output_path)
    print()
    
    # Summary
    print("=" * 60)
    print("SCAN COMPLETED!")
    print(f"Scan time: {scan_time:.2f} seconds")
    print(f"Live devices found: {len(results)}")
    print(f"Results saved to: {output_path}")
    print("=" * 60)
    print()
    input("Press any key to continue...")

if __name__ == "__main__":
    main()
