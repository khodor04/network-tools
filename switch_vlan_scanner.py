#!/usr/bin/env python3
"""
Switch VLAN Scanner Tool
Reads Switch IP Scanner CSV results and scans each switch for configured VLANs
"""

import csv
import configparser
import os
import sys
import time
import glob
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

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

def find_latest_switch_scanner_csv():
    """Find the latest Switch IP Scanner CSV file"""
    # Try to find config.ini in the same directory as the executable
    if getattr(sys, 'frozen', False):
        # Running as compiled executable
        base_dir = os.path.dirname(sys.executable)
    else:
        # Running as script
        base_dir = os.path.dirname(__file__)
    
    results_dir = os.path.join(base_dir, 'results', 'Switch IP Scanner')
    
    if not os.path.exists(results_dir):
        print("Error: Switch IP Scanner results directory not found!")
        print("Please run the Switch IP Scanner first to generate the required CSV file.")
        print(f"Expected directory: {results_dir}")
        sys.exit(1)
    
    # Find all CSV files in the Switch IP Scanner directory
    csv_pattern = os.path.join(results_dir, "Switch IP Scanner-*.csv")
    csv_files = glob.glob(csv_pattern)
    
    if not csv_files:
        print("Error: No Switch IP Scanner CSV files found!")
        print("Please run the Switch IP Scanner first to generate the required CSV file.")
        print(f"Expected pattern: {csv_pattern}")
        sys.exit(1)
    
    # Get the latest file by modification time
    latest_file = max(csv_files, key=os.path.getmtime)
    print(f"Found latest Switch IP Scanner CSV: {os.path.basename(latest_file)}")
    return latest_file

def read_switch_list(csv_file):
    """Read switch list from Switch IP Scanner CSV file"""
    switches = []
    
    try:
        with open(csv_file, 'r', encoding='utf-8') as file:
            reader = csv.DictReader(file)
            for row in reader:
                # Only include switches (devices with Model containing "Switch")
                if 'Switch' in row.get('Model', '') or 'switch' in row.get('Model', '').lower():
                    switches.append({
                        'ip': row['IP Address'],
                        'hostname': row['Hostname'],
                        'model': row['Model'],
                        'mac': row['MAC Address']
                    })
        
        print(f"Found {len(switches)} switches in the CSV file")
        return switches
    
    except Exception as e:
        print(f"Error reading CSV file: {e}")
        sys.exit(1)

def get_vlans_from_switch(switch_ip, hostname, snmp_community, snmp_timeout, snmp_retries, vlan_oid):
    """Get VLAN information from a single switch using SNMP"""
    if not SNMP_AVAILABLE:
        return []
    
    vlans = []
    
    try:
        print(f"  Scanning {switch_ip} ({hostname}) for VLANs...")
        
        # Use single OID that provides both VLAN ID and name
        
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((switch_ip, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity(vlan_oid)),
            lexicographicMode=False):
            
            if errorIndication or errorStatus:
                break
            
            for varBind in varBinds:
                oid, value = varBind
                oid_str = str(oid)
                
                # Extract VLAN ID from OID (last part)
                oid_parts = oid_str.split('.')
                if len(oid_parts) > 0:
                    vlan_id = oid_parts[-1]
                    
                    # Simple string conversion for VLAN name
                    vlan_name = str(value).replace('\x00', '').strip()
                    
                    # If the name is empty or just whitespace, use a default name
                    if not vlan_name or vlan_name.isspace():
                        vlan_name = f"VLAN-{vlan_id}" if vlan_id else "Unknown"
                    
                    vlans.append({
                        'vlan_id': vlan_id,
                        'vlan_name': vlan_name,
                        'status': 'Active'  # Assume active since we found it
                    })
        
        print(f"    Found {len(vlans)} VLANs")
        return vlans
    
    except Exception as e:
        print(f"    Error scanning {switch_ip}: {str(e)[:50]}")
        return []


def scan_all_switches(switches, snmp_community, snmp_timeout, snmp_retries, vlan_oid, max_workers=10):
    """Scan all switches for VLAN information"""
    print(f"Scanning {len(switches)} switches for VLAN configuration...")
    print()
    
    all_results = []
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_switch = {
            executor.submit(
                get_vlans_from_switch, 
                switch['ip'], 
                switch['hostname'], 
                snmp_community, 
                snmp_timeout, 
                snmp_retries, 
                vlan_oid
            ): switch for switch in switches
        }
        
        for i, future in enumerate(as_completed(future_to_switch), 1):
            switch = future_to_switch[future]
            try:
                vlans = future.result()
                
                # Combine VLAN IDs and names into comma-separated strings
                vlan_ids = [vlan['vlan_id'] for vlan in vlans if vlan['vlan_id']]
                vlan_names = [vlan['vlan_name'] for vlan in vlans if vlan['vlan_name']]
                
                # Sort by VLAN ID and create combined strings
                sorted_vlans = sorted(zip(vlan_ids, vlan_names), key=lambda x: int(x[0]) if x[0].isdigit() else 999)
                vlan_ids_str = ', '.join([vlan[0] for vlan in sorted_vlans])
                vlan_names_str = ', '.join([vlan[1] for vlan in sorted_vlans])
                
                # Create one result per switch with combined VLANs
                switch_result = {
                    'switch_ip': switch['ip'],
                    'switch_hostname': switch['hostname'],
                    'switch_model': switch['model'],
                    'switch_mac': switch['mac'],
                    'vlan_ids': vlan_ids_str,
                    'vlan_names': vlan_names_str,
                    'vlan_count': len(vlans)
                }
                
                all_results.append(switch_result)
                print(f"[{i}/{len(switches)}] {switch['ip']} ({switch['hostname']}) - {len(vlans)} VLANs")
                
            except Exception as e:
                print(f"[{i}/{len(switches)}] {switch['ip']} ({switch['hostname']}) - Error: {e}")
    
    return all_results

def save_to_csv(results, output_path):
    """Save VLAN scan results to CSV file"""
    if not results:
        print("No VLAN results to save")
        return
    
    try:
        print(f"Saving {len(results)} switch entries to CSV file...")
        with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['Switch IP', 'Switch Hostname', 'Switch Model', 'Switch MAC', 'VLAN IDs', 'VLAN Names', 'VLAN Count']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            for result in results:
                writer.writerow({
                    'Switch IP': result['switch_ip'],
                    'Switch Hostname': result['switch_hostname'],
                    'Switch Model': result['switch_model'],
                    'Switch MAC': result['switch_mac'],
                    'VLAN IDs': result['vlan_ids'],
                    'VLAN Names': result['vlan_names'],
                    'VLAN Count': result['vlan_count']
                })
        
        print(f"Successfully saved {len(results)} switch entries to {output_path}")
    except Exception as e:
        print(f"Error saving CSV file: {e}")
        sys.exit(1)

def main():
    """Main function"""
    print("=== Switch VLAN Scanner Tool ===")
    print("Scans switches from Switch IP Scanner results for VLAN configuration")
    print()
    
    if not SNMP_AVAILABLE:
        print("WARNING: pysnmp not available. SNMP features will be disabled.")
        print("Install with: pip install pysnmp")
        print()
    
    # Load configuration
    config = load_config()
    
    # Get settings from config
    snmp_community = config.get('SWITCH_IP_SCANNER', 'snmp_community')
    snmp_timeout = config.getint('SWITCH_IP_SCANNER', 'snmp_timeout')
    snmp_retries = config.getint('SWITCH_IP_SCANNER', 'snmp_retries')
    output_prefix = config.get('SWITCH_VLAN_SCANNER', 'output_filename_prefix')
    timestamp_format = config.get('OUTPUT_FORMATS', 'timestamp_format')
    
    # Get VLAN OID (simplified to use single OID)
    vlan_oid = config.get('SWITCH_VLAN_SCANNER', 'oid_dot1q_vlan_index', fallback='1.3.6.1.2.1.17.7.1.4.3.1.1')
    
    # Create output folder structure
    base_output_folder = config.get('GENERAL', 'output_folder', fallback='results')
    vlan_scanner_folder = os.path.join(base_output_folder, 'Switch VLAN Scanner')
    
    if not os.path.exists(vlan_scanner_folder):
        print(f"Creating output directory: {vlan_scanner_folder}")
        os.makedirs(vlan_scanner_folder)
    
    # Generate timestamp
    timestamp = datetime.now().strftime(timestamp_format)
    output_filename = f"{output_prefix}-{timestamp}.csv"
    output_path = os.path.join(vlan_scanner_folder, output_filename)
    
    print(f"Configuration:")
    print(f"  SNMP Community: {snmp_community}")
    print(f"  SNMP Timeout: {snmp_timeout}s")
    print(f"  SNMP Retries: {snmp_retries}")
    print(f"  Output file: {output_path}")
    print()
    
    # Find latest Switch IP Scanner CSV
    csv_file = find_latest_switch_scanner_csv()
    
    # Read switch list from CSV
    switches = read_switch_list(csv_file)
    
    if not switches:
        print("No switches found in the Switch IP Scanner CSV file!")
        print("Please ensure the Switch IP Scanner was run successfully.")
        sys.exit(1)
    
    # Start scanning
    start_time = time.time()
    results = scan_all_switches(switches, snmp_community, snmp_timeout, snmp_retries, vlan_oid)
    scan_time = time.time() - start_time
    
    # Save results
    save_to_csv(results, output_path)
    print()
    
    # Summary
    print("=" * 60)
    print("VLAN SCAN COMPLETED!")
    print(f"Scan time: {scan_time:.2f} seconds")
    print(f"Switches scanned: {len(switches)}")
    print(f"Total switches with VLANs: {len(results)}")
    print(f"Results saved to: {output_path}")
    print("=" * 60)
    print()
    input("Press any key to continue...")

if __name__ == "__main__":
    main()
