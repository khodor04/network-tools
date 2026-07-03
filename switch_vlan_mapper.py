#!/usr/bin/env python3
"""
Switch VLAN Mapper
Maps VLANs to interfaces for each switch from switch_ip_scanner results
"""

import csv
import os
import sys
import time
import sqlite3
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Tuple, Optional, Set

from pysnmp.hlapi import *

# Import configuration
try:
    import configparser
    config = configparser.ConfigParser()
    config.read('config.ini')
    SNMP_COMMUNITY = config.get('SWITCH_IP_SCANNER', 'snmp_community', fallback='public')
    SNMP_TIMEOUT = config.getint('SWITCH_IP_SCANNER', 'snmp_timeout', fallback=2)
    SNMP_RETRIES = config.getint('SWITCH_IP_SCANNER', 'snmp_retries', fallback=1)
    MAX_WORKERS = config.getint('SWITCH_IP_SCANNER', 'max_workers', fallback=10)
except Exception as e:
    print(f"Error loading config: {e}")
    SNMP_COMMUNITY = 'public'
    SNMP_TIMEOUT = 2
    SNMP_RETRIES = 1
    MAX_WORKERS = 10


def get_snmp_value(host, oid, community=SNMP_COMMUNITY, timeout=SNMP_TIMEOUT, retries=SNMP_RETRIES):
    """Get single SNMP value"""
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((host, 161), timeout=timeout, retries=retries),
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
            lexicographicMode=False,
            ignoreNonIncreasingOid=True
        ):
            if errorIndication:
                return None
            elif errorStatus:
                return None
            else:
                for varBind in varBinds:
                    return str(varBind[1])
    except Exception:
        return None
    return None


def get_snmp_walk_values(host, oid, community=SNMP_COMMUNITY, timeout=SNMP_TIMEOUT, retries=SNMP_RETRIES):
    """Get SNMP walk values"""
    values = {}
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((host, 161), timeout=timeout, retries=retries),
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
            lexicographicMode=False,
            ignoreNonIncreasingOid=True
        ):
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


def get_snmp_walk_values_hex(host, oid, community=SNMP_COMMUNITY, timeout=SNMP_TIMEOUT, retries=SNMP_RETRIES):
    """Get SNMP walk values as hex strings"""
    values = {}
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((host, 161), timeout=timeout, retries=retries),
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
            lexicographicMode=False,
            ignoreNonIncreasingOid=True
        ):
            if errorIndication:
                break
            elif errorStatus:
                break
            else:
                for varBind in varBinds:
                    oid_str = str(varBind[0])
                    value = varBind[1]
                    # Convert to hex string
                    if hasattr(value, 'asOctets'):
                        hex_str = value.asOctets().hex().upper()
                    elif hasattr(value, 'asNumbers'):
                        hex_str = bytes(value.asNumbers()).hex().upper()
                    else:
                        hex_str = value.encode('latin-1').hex().upper()
                    values[oid_str] = hex_str
    except Exception:
        pass
    return values


def hex_to_ports(hexstring: str) -> List[int]:
    """Convert SNMP hex string into a list of port numbers where the bit is set"""
    hexstring = hexstring.strip()
    if hexstring.lower().startswith("0x"):
        hexstring = hexstring[2:]
    
    ports = []
    port_num = 1
    
    # Process each byte (2 hex chars) left-to-right
    for i in range(0, len(hexstring), 2):
        if i + 2 <= len(hexstring):  # Ensure we have a complete byte
            try:
                byte = int(hexstring[i:i+2], 16)
                # Each byte has 8 bits, MSB = lowest port
                for bit in range(8):
                    if byte & (1 << (7 - bit)):  # check each bit
                        ports.append(port_num)
                    port_num += 1
            except ValueError:
                # Skip invalid hex bytes
                port_num += 8
                continue
    
    return ports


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


def get_switch_interfaces(switch_ip: str) -> Dict[str, Dict]:
    """Get interface information for a switch - only physical ports"""
    print(f"  Getting interface information from {switch_ip}...")
    
    # Get ifName values first to filter physical ports
    ifname_values = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.31.1.1.1.1")
    if not ifname_values:
        print(f"    Warning: No ifName values found for {switch_ip}")
        return {}
    
    # Filter to only physical ports
    physical_ports = {}
    for oid, ifname in ifname_values.items():
        if is_physical_port(ifname):
            # Extract ifIndex from OID
            ifindex = int(oid.split('.')[-1])
            physical_ports[ifindex] = ifname
    
    if not physical_ports:
        print(f"    Warning: No physical ports found for {switch_ip}")
        return {}
    
    # Get admin status values for physical ports only
    admin_status_values = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.2.2.1.7")
    
    # Get operational status values for physical ports only
    oper_status_values = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.2.2.1.8")
    
    interfaces = {}
    
    for ifindex, ifname in physical_ports.items():
        oid = f"1.3.6.1.2.1.2.2.1.1.{ifindex}"
        admin_status = admin_status_values.get(oid, "1")
        oper_status = oper_status_values.get(oid, "1")
        
        # Interpret status values
        admin_text = {
            "1": "Up (enabled)",
            "2": "Down (disabled)", 
            "3": "Testing"
        }.get(admin_status, f"Unknown ({admin_status})")
        
        oper_text = {
            "1": "Up (link is active)",
            "2": "Down (no link)",
            "3": "Testing",
            "4": "Unknown",
            "5": "Dormant",
            "6": "NotPresent",
            "7": "LowerLayerDown"
        }.get(oper_status, f"Unknown ({oper_status})")
        
        interfaces[ifindex] = {
            'ifname': ifname,
            'admin_status': admin_text,
            'oper_status': oper_text,
            'admin_raw': admin_status,
            'oper_raw': oper_status
        }
    
    print(f"    Found {len(interfaces)} physical ports")
    return interfaces


def get_bridge_port_mapping(switch_ip: str) -> Dict[int, int]:
    """Get bridge port to ifIndex mapping"""
    print(f"  Getting bridge port mapping from {switch_ip}...")
    
    bridge_mapping = {}
    bridge_values = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.17.1.4.1.2")
    
    for oid, ifindex in bridge_values.items():
        # Extract bridge port number from OID
        parts = oid.split('.')
        if len(parts) > 0:
            try:
                bridge_port = int(parts[-1])
                ifindex = int(ifindex)
                bridge_mapping[bridge_port] = ifindex
            except ValueError:
                continue
    
    print(f"    Found {len(bridge_mapping)} bridge port mappings")
    return bridge_mapping


def get_vlan_information(switch_ip: str) -> Dict:
    """Get VLAN information including PVID and tagged/untagged ports"""
    print(f"  Getting VLAN information from {switch_ip}...")
    
    # Get VLAN names
    vlan_names = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.17.7.1.4.3.1.1")
    
    # Get VLAN egress ports (all members) - CURRENT membership
    print(f"    Walking VLAN current egress ports OID...")
    vlan_egress = get_snmp_walk_values_hex(switch_ip, "1.3.6.1.2.1.17.7.1.4.3.1.2")
    print(f"    Found {len(vlan_egress)} egress entries")
    
    # Get VLAN untagged ports - CURRENT membership  
    print(f"    Walking VLAN current untagged ports OID...")
    vlan_untagged = get_snmp_walk_values_hex(switch_ip, "1.3.6.1.2.1.17.7.1.4.3.1.4")
    print(f"    Found {len(vlan_untagged)} untagged entries")
    
    # Get PVID (untagged VLAN per port)
    pvid_values = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.17.7.1.4.5.1.1")
    
    vlans = {}
    
    # Process each VLAN
    for vlan_oid, vlan_name in vlan_names.items():
        # Extract VLAN ID from OID
        parts = vlan_oid.split('.')
        if len(parts) > 0:
            try:
                vlan_id = int(parts[-1])
                
                # Get port memberships - construct correct OIDs
                egress_oid = f"1.3.6.1.2.1.17.7.1.4.3.1.2.{vlan_id}"
                untagged_oid = f"1.3.6.1.2.1.17.7.1.4.3.1.4.{vlan_id}"
                
                egress_hex = vlan_egress.get(egress_oid, "")
                untagged_hex = vlan_untagged.get(untagged_oid, "")
                
                if egress_hex:
                    egress_ports = hex_to_ports(egress_hex)
                    untagged_ports = hex_to_ports(untagged_hex) if untagged_hex else []
                    tagged_ports = [p for p in egress_ports if p not in untagged_ports]
                else:
                    egress_ports = []
                    untagged_ports = []
                    tagged_ports = []
                
                vlans[vlan_id] = {
                    'name': vlan_name,
                    'egress_ports': egress_ports,
                    'untagged_ports': untagged_ports,
                    'tagged_ports': tagged_ports
                }
            except ValueError:
                continue
    
    print(f"    Found {len(vlans)} VLANs")
    
    return vlans, pvid_values


def map_vlans_to_interfaces(switch_ip: str, switch_name: str) -> List[Dict]:
    """Map VLANs to interfaces for a single switch"""
    print(f"Processing {switch_ip} ({switch_name})...")
    
    # Get interface information
    interfaces = get_switch_interfaces(switch_ip)
    if not interfaces:
        return []
    
    # Get bridge port mapping
    bridge_mapping = get_bridge_port_mapping(switch_ip)
    
    # Get VLAN information
    vlans, pvid_values = get_vlan_information(switch_ip)
    
    results = []
    
    # Process each interface
    for ifindex, iface_info in interfaces.items():
        ifname = iface_info['ifname']
        admin_status = iface_info['admin_status']
        oper_status = iface_info['oper_status']
        
        # Find bridge port for this interface
        bridge_port = None
        for bp, idx in bridge_mapping.items():
            if idx == ifindex:
                bridge_port = bp
                break
        
        # Get PVID (untagged VLAN) for this port
        pvid = None
        if bridge_port is not None:
            pvid_oid = f"1.3.6.1.2.1.17.7.1.4.5.1.1.{bridge_port}"
            pvid = pvid_values.get(pvid_oid)
            if pvid:
                pvid = int(pvid)
        
        # Find VLANs this port belongs to
        tagged_vlans = []
        untagged_vlans = []
        
        if bridge_port is not None:
            for vlan_id, vlan_info in vlans.items():
                if bridge_port in vlan_info['egress_ports']:
                    if bridge_port in vlan_info['untagged_ports']:
                        untagged_vlans.append(vlan_id)
                    else:
                        tagged_vlans.append(vlan_id)
        
        # Also check PVID as untagged VLAN
        if pvid and pvid not in untagged_vlans:
            untagged_vlans.append(pvid)
        
        # Format VLAN lists
        tagged_str = ", ".join(map(str, sorted(tagged_vlans))) if tagged_vlans else ""
        untagged_str = ", ".join(map(str, sorted(untagged_vlans))) if untagged_vlans else ""
        
        # Prefix port name with quote to prevent Excel date interpretation
        if ifname and ('/' in ifname or ifname.replace('.', '').replace('-', '').isdigit()):
            ifname = f"'{ifname}"
        
        results.append({
            'Switch IP': switch_ip,
            'Switch Name': switch_name,
            'Interface': ifname,
            'ifIndex': ifindex,
            'Bridge Port': bridge_port,
            'Admin Status': admin_status,
            'Oper Status': oper_status,
            'PVID': pvid,
            'Tagged VLANs': tagged_str,
            'Untagged VLANs': untagged_str
        })
    
    return results


def load_switch_data() -> List[Tuple[str, str]]:
    """Load switch IPs and names from switch_ip_scanner results"""
    # Determine results directory
    if getattr(sys, 'frozen', False):
        # Running as executable
        base_dir = os.path.dirname(sys.executable)
        results_dir = os.path.join(base_dir, 'results', 'Switch IP Scanner')
    else:
        # Running as script
        base_dir = os.path.dirname(__file__)
        results_dir = os.path.join(base_dir, 'dist', 'results', 'Switch IP Scanner')
    
    if not os.path.exists(results_dir):
        print(f"Error: Switch IP Scanner results directory not found: {results_dir}")
        print("Please run switch_ip_scanner.py first to generate the required CSV file.")
        return []
    
    # Find the latest CSV file
    csv_files = [f for f in os.listdir(results_dir) if f.endswith('.csv')]
    if not csv_files:
        print(f"Error: No CSV files found in {results_dir}")
        return []
    
    latest_csv = max(csv_files, key=lambda f: os.path.getmtime(os.path.join(results_dir, f)))
    csv_path = os.path.join(results_dir, latest_csv)
    
    print(f"Loading switch data from: {latest_csv}")
    
    switches = []
    try:
        with open(csv_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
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


def save_to_csv(results: List[Dict], output_dir: str):
    """Save results to CSV file"""
    if not results:
        print("No results to save")
        return
    
    timestamp = time.strftime('%d-%m-%y_%H-%M-%S')
    csv_path = os.path.join(output_dir, f'Switch Vlan Mapper-{timestamp}.csv')
    
    # Sort results by Switch IP, then by Interface
    results.sort(key=lambda x: (x['Switch IP'], x['Interface']))
    
    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        fieldnames = [
            'Switch IP', 'Switch Name', 'Interface', 'ifIndex', 'Bridge Port',
            'Admin Status', 'Oper Status', 'PVID', 'Tagged VLANs', 'Untagged VLANs'
        ]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    
    print(f"Results saved to: {csv_path}")


def main():
    print("Switch VLAN Mapper")
    print("=" * 50)
    
    # Load switch data
    switches = load_switch_data()
    if not switches:
        input("Press any key to continue...")
        return
    
    # Create output directory
    if getattr(sys, 'frozen', False):
        # Running as executable
        base_dir = os.path.dirname(sys.executable)
        output_dir = os.path.join(base_dir, 'results', 'Switch Vlan Mapper')
    else:
        # Running as script
        base_dir = os.path.dirname(__file__)
        output_dir = os.path.join(base_dir, 'dist', 'results', 'Switch Vlan Mapper')
    
    os.makedirs(output_dir, exist_ok=True)
    
    # Process switches
    all_results = []
    
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        future_to_switch = {
            executor.submit(map_vlans_to_interfaces, ip, name): (ip, name) 
            for ip, name in switches
        }
        
        for i, future in enumerate(as_completed(future_to_switch), 1):
            ip, name = future_to_switch[future]
            try:
                results = future.result()
                all_results.extend(results)
                print(f"[{i}/{len(switches)}] {ip} ({name}) - {len(results)} interfaces")
            except Exception as e:
                print(f"[{i}/{len(switches)}] {ip} ({name}) - Error: {e}")
    
    # Save results
    save_to_csv(all_results, output_dir)
    
    print(f"\nCompleted! Processed {len(all_results)} interfaces from {len(switches)} switches")
    input("Press any key to continue...")


if __name__ == "__main__":
    main()
