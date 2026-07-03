#!/usr/bin/env python3
"""
Port Analyzer
Analyzes all switches to determine which ports are uplinks vs access ports.
This helps understand the actual port layout of different switch models.
"""

import os
import sys
import csv
import configparser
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

def get_snmp_walk_values(switch_ip: str, oid: str, community: str = "public", timeout: int = 2) -> dict:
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

def load_switch_data():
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

def get_port_status(switch_ip: str, community: str = "public", timeout: int = 2) -> dict:
    """Get port status information"""
    # Get interface names
    if_names = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.31.1.1.1.1", community, timeout)
    
    # Get admin status (1.3.6.1.2.1.2.2.1.7)
    admin_status = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.2.2.1.7", community, timeout)
    
    # Get operational status (1.3.6.1.2.1.2.2.1.8)
    oper_status = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.2.2.1.8", community, timeout)
    
    # Get interface descriptions (1.3.6.1.2.1.2.2.1.2)
    if_descr = get_snmp_walk_values(switch_ip, "1.3.6.1.2.1.2.2.1.2", community, timeout)
    
    port_info = {}
    
    for if_oid, if_name in if_names.items():
        if is_physical_port(if_name):
            port_number = extract_port_number(if_name)
            if port_number > 0:
                # Get status information
                admin_stat = admin_status.get(if_oid, 'Unknown')
                oper_stat = oper_status.get(if_oid, 'Unknown')
                descr = if_descr.get(if_oid, '')
                
                # Convert status codes
                admin_text = "Up" if admin_stat == "1" else "Down" if admin_stat == "2" else "Testing" if admin_stat == "3" else "Unknown"
                oper_text = "Up" if oper_stat == "1" else "Down" if oper_stat == "2" else "Testing" if oper_stat == "3" else "Unknown" if oper_stat == "4" else "Dormant" if oper_stat == "5" else "NotPresent" if oper_stat == "6" else "LowerLayerDown" if oper_stat == "7" else "Unknown"
                
                port_info[port_number] = {
                    'name': if_name,
                    'admin_status': admin_text,
                    'oper_status': oper_text,
                    'description': descr,
                    'has_connection': oper_stat == "1"  # Up means connected
                }
    
    return port_info

def analyze_port_layout(port_info: dict) -> dict:
    """Analyze port layout to determine uplink vs access ports"""
    if not port_info:
        return {}
    
    # Get all port numbers
    port_numbers = sorted(port_info.keys())
    max_port = max(port_numbers)
    total_ports = len(port_numbers)
    
    analysis = {
        'total_ports': total_ports,
        'max_port': max_port,
        'port_range': f"{min(port_numbers)}-{max_port}",
        'uplink_ports': [],
        'access_ports': [],
        'combo_ports': [],
        'switch_type': 'Unknown'
    }
    
    # Determine switch type based on port count and range
    if total_ports <= 24 and max_port <= 28:
        analysis['switch_type'] = '24-port'
        # For 24-port switches, ports 25+ are typically uplinks
        for port_num in port_numbers:
            if port_num > 24:
                analysis['uplink_ports'].append(port_num)
            else:
                analysis['access_ports'].append(port_num)
    
    elif total_ports <= 48 and max_port <= 52:
        analysis['switch_type'] = '48-port'
        # For 48-port switches, analyze based on port numbers
        for port_num in port_numbers:
            if port_num <= 44:
                # Ports 1-44 are typically access ports
                analysis['access_ports'].append(port_num)
            elif port_num <= 48:
                # Ports 45-48 are combo ports (can be access or uplink)
                analysis['combo_ports'].append(port_num)
            else:
                # Ports 49+ are typically uplinks
                analysis['uplink_ports'].append(port_num)
    
    elif total_ports > 48:
        analysis['switch_type'] = 'Large switch'
        # For large switches, use more sophisticated logic
        for port_num in port_numbers:
            if port_num <= 48:
                analysis['access_ports'].append(port_num)
            elif port_num <= 52:
                analysis['combo_ports'].append(port_num)
            else:
                analysis['uplink_ports'].append(port_num)
    
    return analysis

def analyze_switch(switch_ip: str, switch_name: str, community: str = "public", timeout: int = 2):
    """Analyze a single switch"""
    print(f"Analyzing {switch_ip} ({switch_name})...")
    
    try:
        # Get port information
        port_info = get_port_status(switch_ip, community, timeout)
        
        if not port_info:
            print(f"  No port information found")
            return None
        
        # Analyze port layout
        analysis = analyze_port_layout(port_info)
        
        # Count connections on each port type
        uplink_connections = 0
        access_connections = 0
        combo_connections = 0
        
        for port_num, info in port_info.items():
            if port_num in analysis['uplink_ports']:
                if info['has_connection']:
                    uplink_connections += 1
            elif port_num in analysis['access_ports']:
                if info['has_connection']:
                    access_connections += 1
            elif port_num in analysis['combo_ports']:
                if info['has_connection']:
                    combo_connections += 1
        
        # Add connection counts to analysis
        analysis['uplink_connections'] = uplink_connections
        analysis['access_connections'] = access_connections
        analysis['combo_connections'] = combo_connections
        
        print(f"  Switch Type: {analysis['switch_type']}")
        print(f"  Total Ports: {analysis['total_ports']} (range: {analysis['port_range']})")
        print(f"  Access Ports: {len(analysis['access_ports'])} (connected: {access_connections})")
        print(f"  Combo Ports: {len(analysis['combo_ports'])} (connected: {combo_connections})")
        print(f"  Uplink Ports: {len(analysis['uplink_ports'])} (connected: {uplink_connections})")
        
        return {
            'switch_ip': switch_ip,
            'switch_name': switch_name,
            'analysis': analysis,
            'port_info': port_info
        }
        
    except Exception as e:
        print(f"  Error analyzing switch: {e}")
        return None

def save_analysis_results(results: list, output_dir: str):
    """Save analysis results to CSV"""
    timestamp = datetime.now().strftime("%d-%m-%y_%H-%M-%S")
    csv_filename = f"Port Analysis-{timestamp}.csv"
    csv_path = os.path.join(output_dir, csv_filename)
    
    with open(csv_path, 'w', newline='', encoding='utf-8') as csvfile:
        fieldnames = [
            'Switch IP', 'Switch Name', 'Switch Type', 'Total Ports', 'Port Range',
            'Access Ports', 'Access Connected', 'Combo Ports', 'Combo Connected',
            'Uplink Ports', 'Uplink Connected', 'Analysis Notes'
        ]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        
        for result in results:
            if result:
                analysis = result['analysis']
                writer.writerow({
                    'Switch IP': result['switch_ip'],
                    'Switch Name': result['switch_name'],
                    'Switch Type': analysis['switch_type'],
                    'Total Ports': analysis['total_ports'],
                    'Port Range': analysis['port_range'],
                    'Access Ports': ','.join(map(str, analysis['access_ports'])),
                    'Access Connected': analysis['access_connections'],
                    'Combo Ports': ','.join(map(str, analysis['combo_ports'])),
                    'Combo Connected': analysis['combo_connections'],
                    'Uplink Ports': ','.join(map(str, analysis['uplink_ports'])),
                    'Uplink Connected': analysis['uplink_connections'],
                    'Analysis Notes': f"Max port: {analysis['max_port']}"
                })
    
    print(f"Analysis results saved to: {csv_path}")
    return csv_path

def main():
    """Main function"""
    print("Port Analyzer")
    print("=" * 50)
    
    # Load configuration
    config = load_config()
    snmp_community = config.get('SWITCH_PORT_MAPPER', 'snmp_community', fallback='public')
    snmp_timeout = config.getint('SWITCH_PORT_MAPPER', 'snmp_timeout', fallback=2)
    
    # Load switch data
    switches = load_switch_data()
    if not switches:
        input("Press any key to continue...")
        return
    
    print(f"Analyzing {len(switches)} switches...")
    
    # Analyze each switch
    results = []
    for i, (switch_ip, switch_name) in enumerate(switches, 1):
        print(f"\n[{i}/{len(switches)}] Processing {switch_ip} ({switch_name})...")
        result = analyze_switch(switch_ip, switch_name, snmp_community, snmp_timeout)
        results.append(result)
    
    # Save results
    if getattr(sys, 'frozen', False):
        # Running as executable
        base_dir = os.path.dirname(sys.executable)
        results_dir = os.path.join(base_dir, 'results')
    else:
        # Running as script
        base_dir = os.path.dirname(os.path.abspath(__file__))
        results_dir = os.path.join(base_dir, 'dist', 'results')
    
    output_dir = os.path.join(results_dir, 'Port Analysis')
    os.makedirs(output_dir, exist_ok=True)
    
    csv_path = save_analysis_results(results, output_dir)
    
    # Summary
    print(f"\n" + "=" * 50)
    print("ANALYSIS SUMMARY")
    print("=" * 50)
    
    switch_types = {}
    for result in results:
        if result:
            switch_type = result['analysis']['switch_type']
            if switch_type not in switch_types:
                switch_types[switch_type] = 0
            switch_types[switch_type] += 1
    
    for switch_type, count in switch_types.items():
        print(f"{switch_type}: {count} switches")
    
    print(f"\nDetailed results saved to: {csv_path}")
    input("Press any key to continue...")

if __name__ == "__main__":
    main()
