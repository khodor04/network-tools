#!/usr/bin/env python3
"""
Switch Port Mapper
Maps switch ports to connected devices with VLAN ID, MAC addresses, IP addresses, and vendor information.
Uses OID 1.3.6.1.2.1.17.7.1.2.2.1.2 for direct VLAN-MAC-Port mapping.
"""

import os
import sys
import csv
import configparser
from typing import List, Dict, Tuple, Optional
from datetime import datetime
from pysnmp.hlapi import *

def load_config():
    """Load configuration from config.ini"""
    if getattr(sys, 'frozen', False):
        # Running as executable
        base_dir = os.path.dirname(sys.executable)
        config_path = os.path.join(base_dir, 'config.ini')
    else:
        # Running as script
        base_dir = os.path.dirname(os.path.abspath(__file__))
        config_path = os.path.join(base_dir, 'config.ini')
    
    config = configparser.ConfigParser()
    config.read(config_path)
    return config

def get_snmp_walk_values(switch_ip: str, oid: str, community: str = "public", timeout: int = 2) -> Dict[str, str]:
    """Get SNMP walk values"""
    values = {}
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((switch_ip, 161), timeout=timeout),
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
            lexicographicMode=False):
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid_str = str(varBind[0])
                    value = str(varBind[1])
                    values[oid_str] = value
    except Exception:
        pass
    return values

def parse_vlan_mac_port_oid(oid_str: str) -> Optional[Tuple[int, str, int]]:
    """
    Parse OID to extract VLAN ID, MAC address, and port number.
    
    Examples from your SNMP walk:
    - 1.3.6.1.2.1.17.7.1.2.2.1.2.191.0.4.99.75.234.66 = 9
      -> VLAN 191, MAC 00:04:63:4B:EA:42, Port 9
    - 1.3.6.1.2.1.17.7.1.2.2.1.2.191.0.4.99.77.44.30 = 2
      -> VLAN 191, MAC 00:04:63:4D:2C:1E, Port 2
    """
    try:
        # Split OID by dots
        parts = oid_str.split('.')
        
        # Base OID: 1.3.6.1.2.1.17.7.1.2.2.1.2 (13 parts)
        # After base: VLAN + 6 MAC bytes = 7 parts total
        if len(parts) < 20:  # 13 + 7 = 20
            return None
        
        # Extract VLAN ID (14th part, index 13)
        vlan_id = int(parts[13])
        
        # Extract MAC address (parts 14-19, indices 13-18)
        mac_parts = parts[14:20]
        if len(mac_parts) != 6:
            return None
        
        # Convert MAC parts to hex and format as MAC address
        mac_bytes = []
        for part in mac_parts:
            mac_bytes.append(f"{int(part):02x}")
        mac_address = ':'.join(mac_bytes).upper()
        
        # The port number is the value returned by SNMP, not in the OID
        # We'll need to get it from the SNMP response value
        return (vlan_id, mac_address, None)  # Port will be filled from SNMP value
    
    except (ValueError, IndexError):
        return None

def load_switch_data() -> List[Tuple[str, str]]:
    """Load switch IPs and names from the latest switch_ip_scanner CSV"""
    if getattr(sys, 'frozen', False):
        # Running as executable
        base_dir = os.path.dirname(sys.executable)
        results_dir = os.path.join(base_dir, 'results')
    else:
        # Running as script
        base_dir = os.path.dirname(os.path.abspath(__file__))
        results_dir = os.path.join(base_dir, 'dist', 'results')
    
    switch_scanner_dir = os.path.join(results_dir, 'Switch IP Scanner')
    
    if not os.path.exists(switch_scanner_dir):
        print(f"Error: Switch IP Scanner results not found at {switch_scanner_dir}")
        print("Please run the Switch IP Scanner first.")
        return []
    
    # Find the latest CSV file
    csv_files = [f for f in os.listdir(switch_scanner_dir) if f.endswith('.csv')]
    if not csv_files:
        print(f"Error: No CSV files found in {switch_scanner_dir}")
        return []
    
    latest_csv = max(csv_files, key=lambda x: os.path.getctime(os.path.join(switch_scanner_dir, x)))
    csv_path = os.path.join(switch_scanner_dir, latest_csv)
    
    print(f"Loading switch data from: {latest_csv}")
    
    switches = []
    try:
        with open(csv_path, 'r', newline='', encoding='utf-8') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                ip = row.get('IP Address', '').strip()
                name = row.get('Hostname', '').strip()
                if ip and name:
                    switches.append((ip, name))
    except Exception as e:
        print(f"Error reading CSV file: {e}")
        return []
    
    print(f"Loaded {len(switches)} switches")
    return switches

def get_arp_table(switch_ip: str, community: str = "public", timeout: int = 2) -> Dict[str, str]:
    """Get ARP table from switch"""
    arp_table = {}
    
    # Walk ARP table OID
    arp_oid = "1.3.6.1.2.1.4.22.1.2"  # ipNetToMediaPhysAddress
    
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((switch_ip, 161), timeout=timeout),
            ContextData(),
            ObjectType(ObjectIdentity(arp_oid)),
            lexicographicMode=False):
            
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid_str = str(varBind[0])
                    mac_value = varBind[1]
                    
                    # Extract IP from OID (last 4 octets)
                    oid_parts = oid_str.split('.')
                    if len(oid_parts) >= 4:
                        ip = '.'.join(oid_parts[-4:])
                        
                        # Convert MAC to readable format
                        if hasattr(mac_value, 'asOctets'):
                            mac_bytes = mac_value.asOctets()
                        elif hasattr(mac_value, 'asNumbers'):
                            mac_bytes = bytes(mac_value.asNumbers())
                        else:
                            mac_bytes = mac_value.encode('latin-1')
                        
                        if len(mac_bytes) == 6:
                            mac = ':'.join(f'{b:02x}' for b in mac_bytes).upper()
                            arp_table[mac] = ip
    except Exception:
        pass
    
    return arp_table

def load_mac_oui_database() -> Dict[str, str]:
    """Load MAC OUI database from vendor CSV files"""
    if getattr(sys, 'frozen', False):
        # Running as executable
        base_dir = os.path.dirname(sys.executable)
        results_base = os.path.join(base_dir, 'results')
    else:
        # Running as script
        base_dir = os.path.dirname(os.path.abspath(__file__))
        results_base = os.path.join(base_dir, 'dist', 'results')
    
    # Search for vendor CSV files
    vendor_dirs = [
        os.path.join(results_base, 'Vendors Names'),
        os.path.join(results_base, 'Vendors Names', 'csv'),
        os.path.join(base_dir, 'results', 'Vendors Names'),
        os.path.join(base_dir, 'results', 'Vendors Names', 'csv')
    ]
    
    oui_db = {}
    latest_file = None
    latest_time = 0
    
    for vendor_dir in vendor_dirs:
        if os.path.exists(vendor_dir):
            for filename in os.listdir(vendor_dir):
                if filename.lower().endswith('.csv') and 'vendor' in filename.lower():
                    file_path = os.path.join(vendor_dir, filename)
                    file_time = os.path.getmtime(file_path)
                    if file_time > latest_time:
                        latest_time = file_time
                        latest_file = file_path
    
    if latest_file:
        print(f"Loading vendor database from: {os.path.basename(latest_file)}")
        try:
            with open(latest_file, 'r', newline='', encoding='utf-8') as csvfile:
                reader = csv.DictReader(csvfile)
                for row in reader:
                    # Handle different CSV formats
                    mac_prefix = None
                    vendor = None
                    
                    if 'MAC Prefix' in row and 'Vendor Name' in row:
                        mac_prefix = row['MAC Prefix'].strip()
                        vendor = row['Vendor Name'].strip()
                    elif 'OUI' in row and 'Vendor' in row:
                        mac_prefix = row['OUI'].strip()
                        vendor = row['Vendor'].strip()
                    
                    if mac_prefix and vendor:
                        # Clean up MAC prefix (remove quotes, =, etc.)
                        mac_prefix = mac_prefix.replace('"', '').replace("'", '').replace('=', '').strip()
                        # Normalize format (ensure colons)
                        if ':' not in mac_prefix and len(mac_prefix) == 6:
                            mac_prefix = ':'.join([mac_prefix[i:i+2] for i in range(0, 6, 2)])
                        oui_db[mac_prefix.upper()] = vendor
        except Exception as e:
            print(f"Warning: Error loading vendor database: {e}")
    else:
        print("Warning: No vendor CSV files found")
    
    print(f"Loaded {len(oui_db)} vendor entries")
    return oui_db

def get_mac_oui(mac: str) -> str:
    """Extract OUI (first 3 octets) from MAC address"""
    if not mac or len(mac) < 17:
        return ""
    
    # Remove separators and get first 6 characters
    clean_mac = mac.replace(':', '').replace('-', '').replace('.', '')
    if len(clean_mac) >= 6:
        oui = clean_mac[:6].upper()
        # Add colons back
        return ':'.join([oui[i:i+2] for i in range(0, 6, 2)])
    return ""

def get_vendor_from_mac(mac: str, oui_db: Dict[str, str]) -> str:
    """Get vendor name from MAC address"""
    if not mac:
        return "Unknown"
    
    oui = get_mac_oui(mac)
    if oui in oui_db:
        return oui_db[oui]
    return "Unknown"

def is_physical_port(ifname: str) -> bool:
    """Check if interface name represents a physical port"""
    ifname_lower = ifname.lower()
    
    # Skip non-physical interfaces
    skip_patterns = [
        'loopback', 'lo', 'vlan', 'tunnel', 'null', 'mgmt', 'management',
        'stack', 'trunk', 'uplink', 'backplane', 'internal', 'virtual',
        'bridge', 'aggregate', 'lag', 'port-channel', 'bundle'
    ]
    
    for pattern in skip_patterns:
        if pattern in ifname_lower:
            return False
    
    # Skip interfaces that are just numbers (like ifIndex-123)
    if ifname.startswith('ifIndex-'):
        return False
    
    # Skip very long names that are likely not physical ports
    if len(ifname) > 20:
        return False
    
    return True

def is_uplink_port(port_number: int, switch_name: str) -> bool:
    """
    Determine if a port is an uplink port.
    Uplink ports are typically the highest numbered ports on a switch.
    """
    # Common uplink port patterns
    uplink_ports = [51, 52, 49, 50, 47, 48, 45, 46, 43, 44, 41, 42, 39, 40, 37, 38, 35, 36, 33, 34, 31, 32]
    
    # Check if port is in common uplink range
    if port_number in uplink_ports:
        return True
    
    # For switches with 24 ports, ports 25+ are often uplinks
    if port_number > 24:
        return True
    
    return False

def get_switch_port_mappings(switch_ip: str, switch_name: str, core_arp: Dict[str, str], oui_db: Dict[str, str], 
                           vlan_mac_port_oid: str, include_uplinks: bool, core_vlan_mapping: Dict[int, str], 
                           snmp_community: str, snmp_timeout: int, asset_list: Dict[str, str]) -> List[Dict]:
    """Get port mappings for a single switch - show all ports like original"""
    print(f"Processing {switch_ip} ({switch_name})...")
    
    # Get interface names (like original switch port mapper)
    print(f"  Getting interface information from {switch_ip}...")
    if_names = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.31.1.1.1.1")
    
    # Get LLDP and CDP neighbor information
    lldp_neighbors = get_lldp_neighbors(switch_ip, snmp_community, snmp_timeout)
    cdp_neighbors = get_cdp_neighbors(switch_ip, snmp_community, snmp_timeout)
    
    # Get VLAN-MAC-Port mappings for MAC/IP/Vendor info
    print(f"  Getting VLAN-MAC-Port mappings from {switch_ip}...")
    vlan_mac_port_data = get_snmp_walk_values(switch_ip, vlan_mac_port_oid)
    
    # Check if this switch uses internal VLAN IDs (1,2,3,4,5,6) instead of real VLAN IDs
    switch_vlan_mapping = {}
    if vlan_mac_port_data:
        # Get a sample of VLAN IDs from this switch
        sample_vlans = set()
        for oid_str, port_value in vlan_mac_port_data.items():
            parsed = parse_vlan_mac_port_oid(oid_str)
            if parsed:
                vlan_id, _, _ = parsed
                sample_vlans.add(vlan_id)
        
        # Check if this switch uses internal VLAN IDs
        # If we see VLANs 1,2,3,4,5,6 but they don't match the core VLANs, get the mapping
        internal_vlans = {1, 2, 3, 4, 5, 6}
        real_vlans = set(core_vlan_mapping.keys())
        
        # Check if switch has internal VLANs that don't match core VLANs
        has_internal_vlans = sample_vlans.intersection(internal_vlans)
        has_real_vlans = sample_vlans.intersection(real_vlans)
        
        # If we have internal VLANs but they don't match real VLANs, get mapping
        if has_internal_vlans and not has_real_vlans:
            print(f"  Switch uses internal VLAN IDs, getting mapping...")
            switch_vlan_mapping = get_switch_vlan_mapping(switch_ip, snmp_community, snmp_timeout)
            print(f"  Found VLAN mapping: {switch_vlan_mapping}")
        # Also check if we have a mix of internal and real VLANs (some switches might have both)
        elif has_internal_vlans and has_real_vlans:
            # Check if the internal VLANs are different from the real VLANs
            internal_only = has_internal_vlans - has_real_vlans
            if internal_only:
                print(f"  Switch has mixed VLAN IDs, getting mapping for internal VLANs: {internal_only}")
                switch_vlan_mapping = get_switch_vlan_mapping(switch_ip, snmp_community, snmp_timeout)
                print(f"  Found VLAN mapping: {switch_vlan_mapping}")
    
    # Create MAC mapping: port_number -> {mac, vlan, ip, vendor}
    port_mac_data = {}
    if vlan_mac_port_data:
        for oid_str, port_value in vlan_mac_port_data.items():
            parsed = parse_vlan_mac_port_oid(oid_str)
            if parsed:
                vlan_id, mac_address, _ = parsed
                # Port number comes from the SNMP value, not the OID
                port_number = int(port_value)
                
                # Skip port 0 and uplink ports (25+) if not included
                if port_number == 0:
                    continue
                if not include_uplinks and is_uplink_port(port_number, switch_name):
                    continue
                
                # Convert internal VLAN ID to real VLAN ID if needed
                # The mapping is internal -> real, so we need the reverse
                reverse_mapping = {v: k for k, v in switch_vlan_mapping.items()}
                real_vlan_id = reverse_mapping.get(vlan_id, vlan_id)
                
                # For each port, keep the first MAC address found (prefer VLAN 191 over VLAN 1)
                if port_number not in port_mac_data or real_vlan_id == 191:
                    ip_address = core_arp.get(mac_address, '')
                    vendor = get_vendor_from_mac(mac_address, oui_db)
                    
                    # Get hostname: First try asset list, then LLDP, then CDP
                    hostname = get_hostname_from_asset_list(mac_address, asset_list)
                    if not hostname:
                        hostname = lldp_neighbors.get(port_number, '') or cdp_neighbors.get(port_number, '')
                    
                    port_mac_data[port_number] = {
                        'mac': mac_address,
                        'vlan': real_vlan_id,
                        'ip': ip_address,
                        'vendor': vendor,
                        'hostname': hostname
                    }
    
    # Process all interfaces (like original)
    port_mappings = []
    for if_oid, if_name in if_names.items():
        if is_physical_port(if_name):
            # Extract port number from interface name (e.g., "1/1" -> 1, "1/25" -> 25)
            port_number = extract_port_number(if_name)
            
            # Skip uplink ports if not included
            if not include_uplinks and is_uplink_port(port_number, switch_name):
                continue
            
            # Get MAC/IP/Vendor data if available
            mac_data = port_mac_data.get(port_number, {})
            
            # Prefix port name with quote to prevent Excel date interpretation
            if if_name and ('/' in if_name or if_name.replace('.', '').replace('-', '').isdigit()):
                if_name = f"'{if_name}"
            
            port_mappings.append({
                'Switch IP': switch_ip,
                'Switch Name': switch_name,
                'Port': if_name,
                'MAC Address': mac_data.get('mac', ''),
                'IP Address': mac_data.get('ip', ''),
                'Vendor': mac_data.get('vendor', ''),
                'VLAN ID': mac_data.get('vlan', ''),
                'Hostname': mac_data.get('hostname', '')
            })
    
    # Debug: Print some port mapping info
    print(f"  Port MAC data: {len(port_mac_data)} entries")
    for port, data in list(port_mac_data.items())[:5]:  # Show first 5
        print(f"    Port {port}: MAC={data.get('mac', 'N/A')}, VLAN={data.get('vlan', 'N/A')}")
    
    print(f"  Found {len(port_mappings)} ports")
    return port_mappings

def extract_port_number(if_name: str) -> int:
    """Extract port number from interface name"""
    try:
        # Handle formats like "1/1", "1/25", "port1.0.1", etc.
        if '/' in if_name:
            # Format: "1/1" -> extract second number
            parts = if_name.split('/')
            if len(parts) >= 2:
                return int(parts[1])
        elif if_name.startswith('port') and '.' in if_name:
            # Format: "port1.0.1" -> extract last number
            parts = if_name.split('.')
            if len(parts) >= 3:
                return int(parts[2])
        elif if_name.isdigit():
            # Format: "1", "25" -> use as is
            return int(if_name)
    except (ValueError, IndexError):
        pass
    return 0  # Default if can't parse

def get_core_vlan_mapping(core_switch_ip: str, snmp_community: str, snmp_timeout: int) -> Dict[int, str]:
    """Get VLAN mapping from core switch"""
    print(f"Getting VLAN mapping from core switch {core_switch_ip}...")
    vlan_data = get_snmp_walk_values(core_switch_ip, "1.3.6.1.2.1.17.7.1.4.3.1.1", snmp_community, snmp_timeout)
    
    vlan_mapping = {}
    for oid_str, vlan_name in vlan_data.items():
        # Extract VLAN ID from OID (last part)
        try:
            vlan_id = int(oid_str.split('.')[-1])
            vlan_mapping[vlan_id] = vlan_name
        except (ValueError, IndexError):
            continue
    
    print(f"Found {len(vlan_mapping)} VLANs on core switch")
    return vlan_mapping

def get_switch_vlan_mapping(switch_ip: str, snmp_community: str, snmp_timeout: int) -> Dict[int, int]:
    """Get internal VLAN ID to real VLAN ID mapping from switch"""
    vlan_data = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.17.7.1.4.2.1.3.0", snmp_community, snmp_timeout)
    
    vlan_mapping = {}
    for oid_str, real_vlan_id in vlan_data.items():
        # Extract internal VLAN ID from OID (last part)
        try:
            internal_vlan_id = int(oid_str.split('.')[-1])
            real_vlan_id = int(real_vlan_id)
            vlan_mapping[internal_vlan_id] = real_vlan_id
        except (ValueError, IndexError):
            continue
    
    return vlan_mapping

def get_lldp_neighbors(switch_ip: str, snmp_community: str, snmp_timeout: int) -> Dict[int, str]:
    """Get LLDP neighbor hostnames mapped by port number"""
    print(f"  Getting LLDP neighbor information from {switch_ip}...")
    
    # LLDP MIB OIDs
    lldp_rem_sys_name_oid = "1.0.8802.1.1.2.1.4.1.1.9"  # lldpRemSysName
    lldp_rem_local_port_num_oid = "1.0.8802.1.1.2.1.4.1.1.2"  # lldpRemLocalPortNum
    
    # Get LLDP system names
    lldp_names = get_snmp_walk_values(switch_ip, lldp_rem_sys_name_oid, snmp_community, snmp_timeout)
    
    # Get interface names to map ifIndex to port numbers
    if_names = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.31.1.1.1.1", snmp_community, snmp_timeout)
    
    # Map port numbers to hostnames
    port_hostnames = {}
    
    # Extract ifIndex and hostnames from OIDs
    for oid_str, hostname in lldp_names.items():
        try:
            # OID format: 1.0.8802.1.1.2.1.4.1.1.9.<timeMark>.<localPortNum>.<remLocalPortNum>.<remIndex>
            parts = oid_str.split('.')
            if len(parts) >= 4:
                local_if_index = int(parts[-2])  # Second to last part is local ifIndex
                
                # Find the physical port name for this ifIndex
                for if_oid, if_name in if_names.items():
                    if is_physical_port(if_name):
                        try:
                            if_index = int(if_oid.split('.')[-1])
                            if if_index == local_if_index:
                                port_number = extract_port_number(if_name)
                                if port_number > 0:
                                    port_hostnames[port_number] = hostname.strip()
                                break
                        except (ValueError, IndexError):
                            continue
        except (ValueError, IndexError):
            continue
    
    print(f"  Found {len(port_hostnames)} LLDP neighbors")
    return port_hostnames

def get_cdp_neighbors(switch_ip: str, snmp_community: str, snmp_timeout: int) -> Dict[int, str]:
    """Get CDP neighbor hostnames mapped by port number"""
    print(f"  Getting CDP neighbor information from {switch_ip}...")
    
    # CDP MIB OIDs (Cisco specific)
    cdp_cache_device_id_oid = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"  # cdpCacheDeviceId
    cdp_cache_if_index_oid = "1.3.6.1.4.1.9.9.23.1.2.1.1.3"   # cdpCacheIfIndex
    
    # Get CDP device IDs and interface indexes
    cdp_devices = get_snmp_walk_values(switch_ip, cdp_cache_device_id_oid, snmp_community, snmp_timeout)
    cdp_if_indexes = get_snmp_walk_values(switch_ip, cdp_cache_if_index_oid, snmp_community, snmp_timeout)
    
    # Map interface indexes to device IDs
    if_index_to_device = {}
    for oid_str, device_id in cdp_devices.items():
        try:
            # OID format: 1.3.6.1.4.1.9.9.23.1.2.1.1.6.<cdpCacheIfIndex>.<cdpCacheDeviceIndex>
            parts = oid_str.split('.')
            if len(parts) >= 2:
                cdp_if_index = int(parts[-2])
                if_index_to_device[cdp_if_index] = device_id.strip()
        except (ValueError, IndexError):
            continue
    
    # Get interface names to map ifIndex to port numbers
    if_names = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.31.1.1.1.1", snmp_community, snmp_timeout)
    
    # Map port numbers to hostnames
    port_hostnames = {}
    for if_oid, if_name in if_names.items():
        if is_physical_port(if_name):
            try:
                # Extract ifIndex from OID
                if_index = int(if_oid.split('.')[-1])
                if if_index in if_index_to_device:
                    port_number = extract_port_number(if_name)
                    if port_number > 0:
                        port_hostnames[port_number] = if_index_to_device[if_index]
            except (ValueError, IndexError):
                continue
    
    print(f"  Found {len(port_hostnames)} CDP neighbors")
    return port_hostnames

def load_asset_list() -> Dict[str, str]:
    """Load asset list CSV with MAC addresses and device names"""
    print("Loading asset list from Asset List folder...")
    
    # Determine base directory
    if getattr(sys, 'frozen', False):
        # Running as executable
        base_dir = os.path.dirname(sys.executable)
    else:
        # Running as script
        base_dir = os.path.dirname(os.path.abspath(__file__))
    
    # Look for Asset List folder in results directory
    if getattr(sys, 'frozen', False):
        # Running as executable - look in current directory
        asset_list_dir = os.path.join(base_dir, "results", "Asset List")
    else:
        # Running as script - look in dist/results
        results_dir = os.path.join(base_dir, "dist", "results")
        asset_list_dir = os.path.join(results_dir, "Asset List")
    
    if not os.path.exists(asset_list_dir):
        print(f"  Asset List folder not found: {asset_list_dir}")
        return {}
    
    # Find the latest CSV file in Asset List folder
    csv_files = [f for f in os.listdir(asset_list_dir) if f.lower().endswith('.csv')]
    if not csv_files:
        print(f"  No CSV files found in Asset List folder")
        return {}
    
    # Get the most recent CSV file
    latest_csv = max(csv_files, key=lambda x: os.path.getmtime(os.path.join(asset_list_dir, x)))
    csv_path = os.path.join(asset_list_dir, latest_csv)
    
    print(f"  Loading asset list from: {latest_csv}")
    
    asset_mapping = {}
    try:
        with open(csv_path, 'r', encoding='utf-8') as csvfile:
            # Try to detect delimiter
            sample = csvfile.read(1024)
            csvfile.seek(0)
            sniffer = csv.Sniffer()
            delimiter = sniffer.sniff(sample).delimiter
            
            reader = csv.DictReader(csvfile, delimiter=delimiter)
            
            for row in reader:
                # Look for MAC and Name columns (case insensitive)
                mac_key = None
                name_key = None
                
                for key in row.keys():
                    if key.lower() in ['mac', 'mac address', 'macaddress']:
                        mac_key = key
                    elif key.lower() in ['name', 'device name', 'devicename', 'hostname']:
                        name_key = key
                
                if mac_key and name_key and row[mac_key] and row[name_key]:
                    mac_address = row[mac_key].strip().replace(':', '').replace('-', '').replace('.', '').upper()
                    device_name = row[name_key].strip()
                    
                    if len(mac_address) == 12:  # Valid MAC length
                        asset_mapping[mac_address] = device_name
    
    except Exception as e:
        print(f"  Error loading asset list: {e}")
        return {}
    
    print(f"  Loaded {len(asset_mapping)} devices from asset list")
    return asset_mapping

def get_hostname_from_asset_list(mac_address: str, asset_list: Dict[str, str]) -> str:
    """Get hostname from asset list by MAC address"""
    if not mac_address or not asset_list:
        return ''
    
    # Normalize MAC address (remove separators and convert to uppercase)
    normalized_mac = mac_address.replace(':', '').replace('-', '').replace('.', '').upper()
    
    return asset_list.get(normalized_mac, '')

def main():
    """Main function"""
    print("Switch Port Mapper")
    print("=" * 50)
    
    # Load configuration
    config = load_config()
    core_switch_ip = config.get('SWITCH_PORT_MAPPER', 'core_switch_ip', fallback='')
    snmp_community = config.get('SWITCH_PORT_MAPPER', 'snmp_community', fallback='public')
    snmp_timeout = config.getint('SWITCH_PORT_MAPPER', 'snmp_timeout', fallback=2)
    vlan_mac_port_oid = config.get('SWITCH_PORT_MAPPER', 'oid_vlan_mac_port', fallback='1.3.6.1.2.1.17.7.1.2.2.1.2')
    include_uplinks = config.getboolean('SWITCH_PORT_MAPPER', 'include_uplinks', fallback=False)
    exclude_switches_raw = config.get('SWITCH_PORT_MAPPER', 'exclude_switches', fallback='')
    
    if not core_switch_ip:
        print("Error: core_switch_ip not found in config.ini")
        input("Press any key to continue...")
        return
    
    # Parse excluded switches
    exclude_switches = []
    if exclude_switches_raw:
        exclude_switches = [ip.strip() for ip in exclude_switches_raw.split(',') if ip.strip()]
        print(f"Excluding switches: {exclude_switches}")
    
    print(f"Include uplinks: {include_uplinks}")
    
    # Load switch data
    switches = load_switch_data()
    if not switches:
        input("Press any key to continue...")
        return
    
    # Filter out excluded switches
    filtered_switches = [(ip, name) for ip, name in switches if ip not in exclude_switches]
    print(f"Processing {len(filtered_switches)} switches (excluded {len(switches) - len(filtered_switches)})")
    
    # Load vendor database
    oui_db = load_mac_oui_database()
    
    # Load asset list
    asset_list = load_asset_list()
    
    # Get core switch VLAN mapping
    core_vlan_mapping = get_core_vlan_mapping(core_switch_ip, snmp_community, snmp_timeout)
    
    # Get ARP cache from core switch
    print(f"Getting ARP cache from core switch {core_switch_ip}...")
    core_arp = get_arp_table(core_switch_ip, snmp_community, snmp_timeout)
    print(f"Found {len(core_arp)} ARP entries from core switch")
    
    # Process all switches
    all_mappings = []
    for i, (switch_ip, switch_name) in enumerate(filtered_switches, 1):
        try:
            mappings = get_switch_port_mappings(switch_ip, switch_name, core_arp, oui_db, 
                                              vlan_mac_port_oid, include_uplinks, core_vlan_mapping, 
                                              snmp_community, snmp_timeout, asset_list)
            all_mappings.extend(mappings)
            print(f"[{i}/{len(filtered_switches)}] {switch_ip} ({switch_name}) - {len(mappings)} ports")
        except Exception as e:
            print(f"[{i}/{len(filtered_switches)}] {switch_ip} ({switch_name}) - Error: {e}")
    
    # Save results
    if getattr(sys, 'frozen', False):
        # Running as executable
        base_dir = os.path.dirname(sys.executable)
        results_dir = os.path.join(base_dir, 'results')
    else:
        # Running as script
        base_dir = os.path.dirname(os.path.abspath(__file__))
        results_dir = os.path.join(base_dir, 'dist', 'results')
    
    output_dir = os.path.join(results_dir, 'Edge Switch Port Mapper')
    os.makedirs(output_dir, exist_ok=True)
    
    timestamp = datetime.now().strftime("%d-%m-%y_%H-%M-%S")
    csv_filename = f"Edge Switch Port Mapper-{timestamp}.csv"
    csv_path = os.path.join(output_dir, csv_filename)
    
    # Write CSV
    if all_mappings:
        with open(csv_path, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['Switch IP', 'Switch Name', 'Port', 'MAC Address', 'IP Address', 'Vendor', 'VLAN ID', 'Hostname']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames, quoting=csv.QUOTE_ALL)
            writer.writeheader()
            writer.writerows(all_mappings)
        
        print(f"Results saved to: {csv_path}")
    else:
        print("No port mappings found")
    
    print(f"\nCompleted! Processed {len(all_mappings)} ports from {len(filtered_switches)} switches")
    input("Press any key to continue...")

if __name__ == "__main__":
    main()