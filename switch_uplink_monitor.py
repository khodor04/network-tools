#!/usr/bin/env python3
"""
Switch Uplink Monitor
Monitors uplink ports on switches and shows connection status
"""

import os
import sys
import csv
import configparser
from datetime import datetime
from pathlib import Path

# SNMP imports
try:
    from pysnmp.hlapi import *
    SNMP_AVAILABLE = True
except ImportError:
    print("Error: pysnmp not available. Install with: pip install pysnmp")
    sys.exit(1)

class SwitchUplinkMonitor:
    def __init__(self):
        """Initialize Switch Uplink Monitor"""
        self.config = self.load_config()
        self.snmp_community = self.config.get('SWITCH_UPLINK_MONITOR', 'snmp_community', fallback='public')
        self.results_dir = Path("results/Switch Uplink Monitor")
        self.results_dir.mkdir(parents=True, exist_ok=True)
        
        # Load configuration settings
        self.discovery_timeout = int(self.config.get('SWITCH_UPLINK_MONITOR', 'discovery_timeout', fallback='10'))
        self.max_ports_to_check = int(self.config.get('SWITCH_UPLINK_MONITOR', 'max_ports_to_check', fallback='100'))
        self.cache_discovered_ports = self.config.getboolean('SWITCH_UPLINK_MONITOR', 'cache_discovered_ports', fallback=True)
        
        # Load core switch patterns from config
        core_patterns_str = self.config.get('SWITCH_UPLINK_MONITOR', 'core_patterns', fallback='core,distribution,hp-core,main,backbone')
        self.core_patterns = [pattern.strip() for pattern in core_patterns_str.split(',')]
        
        # No hardcoded port ranges - everything discovered via SNMP
        
        # Load cached fiber ports
        self.cached_fiber_ports = self.load_cached_fiber_ports()
    
    def load_config(self):
        """Load configuration from config.ini"""
        config_path = "config.ini"
        if not os.path.exists(config_path):
            # Try to find config.ini in the same directory as the executable
            if hasattr(sys, 'frozen'):
                config_path = os.path.join(os.path.dirname(sys.executable), "config.ini")
        
        if not os.path.exists(config_path):
            print(f"Error: Config file not found at {config_path}")
            sys.exit(1)
        
        config = configparser.ConfigParser()
        config.read(config_path)
        return config
    
    
    def load_cached_fiber_ports(self):
        """Load cached fiber ports from config file"""
        cached_ports = {}
        try:
            for key, value in self.config.items('SWITCH_FIBER_MONITOR'):
                if key.startswith('cached_') and key != 'cached_discovered_ports':
                    switch_ip = key.replace('cached_', '')
                    try:
                        ports = [int(p.strip()) for p in value.split(',')]
                        cached_ports[switch_ip] = ports
                    except ValueError:
                        continue
        except Exception:
            pass
        return cached_ports
    
    def save_cached_fiber_ports(self, switch_ip, fiber_ports):
        """Save discovered fiber ports to config file for caching"""
        if not self.cache_discovered_ports:
            return
        
        try:
            # Update the config object
            cache_key = f"cached_{switch_ip}"
            ports_str = ','.join(map(str, fiber_ports))
            self.config.set('SWITCH_FIBER_MONITOR', cache_key, ports_str)
            
            # Write to file
            with open('config.ini', 'w') as f:
                self.config.write(f)
            
            # Update in-memory cache
            self.cached_fiber_ports[switch_ip] = fiber_ports
            
        except Exception as e:
            print(f"Warning: Could not cache fiber ports for {switch_ip}: {e}")
    
    
    def find_latest_switch_scanner_csv(self):
        """Find the latest Switch IP Scanner CSV file"""
        switch_scanner_dir = Path("results/Switch IP Scanner")
        
        if not switch_scanner_dir.exists():
            print("Error: Switch IP Scanner results directory not found!")
            print("Please run Switch IP Scanner first to generate the required CSV file.")
            sys.exit(1)
        
        # Find the latest CSV file
        csv_files = list(switch_scanner_dir.glob("*.csv"))
        if not csv_files:
            print("Error: No Switch IP Scanner CSV files found!")
            print("Please run Switch IP Scanner first to generate the required CSV file.")
            sys.exit(1)
        
        # Sort by modification time and get the latest
        latest_csv = max(csv_files, key=lambda x: x.stat().st_mtime)
        print(f"Using Switch IP Scanner CSV: {latest_csv.name}")
        return latest_csv
    
    def load_switches_from_csv(self, csv_file):
        """Load switch information from CSV file"""
        switches = []
        
        try:
            with open(csv_file, 'r', newline='', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    # Handle different column name formats
                    ip_key = 'IP_Address' if 'IP_Address' in row else 'IP Address'
                    model_key = 'Model' if 'Model' in row else 'model'
                    hostname_key = 'Hostname' if 'Hostname' in row else 'hostname'
                    mac_key = 'MAC_Address' if 'MAC_Address' in row else 'MAC Address'
                    oid_key = 'OID' if 'OID' in row else 'oid'
                    
                    if row.get(ip_key) and row.get(model_key):
                        switches.append({
                            'ip': row[ip_key],
                            'model': row[model_key],
                            'hostname': row.get(hostname_key, 'Unknown'),
                            'mac': row.get(mac_key, 'Unknown'),
                            'oid': row.get(oid_key, 'Unknown')
                        })
        except Exception as e:
            print(f"Error reading CSV file: {e}")
            sys.exit(1)
        
        print(f"Loaded {len(switches)} switches from CSV")
        return switches
    
    def _decode_snmp_octet_string(self, octet_string_value):
        """Decode pysnmp OctetString values to human-readable format"""
        try:
            # Handle pysnmp OctetString objects
            if hasattr(octet_string_value, 'asOctets'):
                raw_bytes = octet_string_value.asOctets()
            elif hasattr(octet_string_value, 'asNumbers'):
                # Convert from numbers to bytes
                raw_bytes = bytes(octet_string_value.asNumbers())
            else:
                raw_bytes = bytes(octet_string_value)
            
            # Skip empty or null values
            if not raw_bytes or len(raw_bytes) == 0:
                return "Unknown"
            
            # Try UTF-8 decoding first
            try:
                decoded = raw_bytes.decode('utf-8', errors='ignore')
                # Clean up the decoded string
                decoded = decoded.strip()
                if decoded and len(decoded) > 0:
                    # Check if it contains only printable characters and is reasonable length
                    if all(ord(c) < 128 and (c.isprintable() or c.isspace()) for c in decoded) and len(decoded) < 100:
                        return decoded
            except:
                pass
            
            # Try to interpret as MAC address (hex format) - 6 bytes
            if len(raw_bytes) == 6:
                mac_parts = [f"{b:02x}" for b in raw_bytes]
                if all(len(part) == 2 for part in mac_parts):
                    return ":".join(mac_parts)
            
            # Try to interpret as hex string and convert to MAC if appropriate
            try:
                hex_str = raw_bytes.hex()
                if len(hex_str) == 12:  # MAC address length
                    return ":".join([hex_str[i:i+2] for i in range(0, 12, 2)])
                elif len(hex_str) == 6:  # 3-byte MAC (truncated)
                    return ":".join([hex_str[i:i+2] for i in range(0, 6, 2)])
            except:
                pass
            
            # Try to clean up hex representation
            try:
                hex_str = raw_bytes.hex()
                # If it's a reasonable length hex string, try to format it
                if 6 <= len(hex_str) <= 20:
                    # Try to format as MAC address
                    if len(hex_str) == 12:
                        return ":".join([hex_str[i:i+2] for i in range(0, 12, 2)])
                    elif len(hex_str) == 6:
                        return ":".join([hex_str[i:i+2] for i in range(0, 6, 2)])
                    else:
                        # Just return the hex string
                        return hex_str
            except:
                pass
            
            # Try ASCII decoding with error replacement
            try:
                decoded = raw_bytes.decode('ascii', errors='replace')
                # Remove replacement characters and clean up
                decoded = decoded.replace('\ufffd', '').strip()
                if decoded and len(decoded) > 0:
                    return decoded
            except:
                pass
            
            # Last resort: return a generic device identifier
            return f"Device-{len(raw_bytes)}"
            
        except Exception as e:
            return "Unknown"

    def discover_uplink_ports(self, switch_ip, switch_model, switch_hostname):
        """Discover uplink ports using LLDP - show only uplink connections"""
        print(f"    Discovering LLDP uplink connections...")
        uplink_ports = []
        
        # Use core/distribution switch patterns from config
        core_patterns = self.core_patterns
        
        # Check if this is a core switch
        is_core_switch = any(pattern.lower() in switch_hostname.lower() or 
                           pattern.lower() in switch_model.lower() 
                           for pattern in core_patterns)
        
        try:
            # Walk LLDP remote system name table to find actual connections
            lldp_entries = {}
            
            # Increase timeout for core switches and use higher maxRows
            timeout = 10 if is_core_switch else 5
            max_rows = 1000 if is_core_switch else 500
            
            # First, get system names with proper decoding
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=timeout, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity('1.0.8802.1.1.2.1.4.1.1.9')),  # lldpRemSysName
                lexicographicMode=False,
                maxRows=max_rows):
                
                if errorIndication:
                    print(f"    Error getting system names: {errorIndication}")
                    break
                elif errorStatus:
                    print(f"    Error getting system names: {errorStatus}")
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        remote_sys_name = self._decode_snmp_octet_string(value)
                        
                        if not remote_sys_name or remote_sys_name == 'No Such Instance currently exists at this OID':
                            continue
                        
                        # Parse OID: 1.0.8802.1.1.2.1.4.1.1.9.timeMark.localPortNum.remoteIndex
                        oid_parts = str(oid_str).replace('1.0.8802.1.1.2.1.4.1.1.9.', '').split('.')
                        if len(oid_parts) >= 3:
                            time_mark = oid_parts[0]
                            local_port = oid_parts[1]
                            remote_index = oid_parts[2]
                            
                            entry_key = f"{time_mark}.{local_port}.{remote_index}"
                            
                            if entry_key not in lldp_entries:
                                lldp_entries[entry_key] = {
                                    'time_mark': time_mark,
                                    'local_port': local_port,
                                    'remote_index': remote_index
                                }
                            
                            lldp_entries[entry_key]['remote_system_name'] = remote_sys_name
                            print(f"    Found LLDP neighbor: {remote_sys_name} on local port {local_port}")
            
            # Then, get chassis IDs with proper decoding
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=timeout, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity('1.0.8802.1.1.2.1.4.1.1.5')),  # lldpRemChassisId
                lexicographicMode=False,
                maxRows=max_rows):
                
                if errorIndication:
                    print(f"    Error getting chassis IDs: {errorIndication}")
                    break
                elif errorStatus:
                    print(f"    Error getting chassis IDs: {errorStatus}")
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        chassis_id = self._decode_snmp_octet_string(value)
                        
                        if not chassis_id or chassis_id == 'No Such Instance currently exists at this OID':
                            continue
                        
                        # Parse OID: 1.0.8802.1.1.2.1.4.1.1.5.timeMark.localPortNum.remoteIndex
                        oid_parts = str(oid_str).replace('1.0.8802.1.1.2.1.4.1.1.5.', '').split('.')
                        if len(oid_parts) >= 3:
                            time_mark = oid_parts[0]
                            local_port = oid_parts[1]
                            remote_index = oid_parts[2]
                            
                            entry_key = f"{time_mark}.{local_port}.{remote_index}"
                            
                            if entry_key not in lldp_entries:
                                lldp_entries[entry_key] = {
                                    'time_mark': time_mark,
                                    'local_port': local_port,
                                    'remote_index': remote_index
                                }
                            
                            lldp_entries[entry_key]['chassis_id'] = chassis_id
                            
                            # If no system name, try to use chassis ID or create a better fallback
                            if 'remote_system_name' not in lldp_entries[entry_key]:
                                # Try to use chassis ID if it looks like a device name
                                if len(chassis_id) > 3 and all(ord(c) < 128 and c.isprintable() for c in chassis_id):
                                    lldp_entries[entry_key]['remote_system_name'] = chassis_id
                                else:
                                    # Use a more descriptive fallback
                                    lldp_entries[entry_key]['remote_system_name'] = f"Device-{local_port}"
                                
                                print(f"    Found LLDP neighbor: {lldp_entries[entry_key]['remote_system_name']} on local port {local_port}")
            
            print(f"    Found {len(lldp_entries)} total LLDP entries")
            
            # Process each LLDP entry and determine if it should be included
            for entry_key, entry_data in lldp_entries.items():
                remote_system = entry_data['remote_system_name']
                
                # Determine if this connection should be included as an uplink
                should_include = False
                
                if is_core_switch:
                    # For core switches, show ALL connections (both switches and end devices)
                    # This matches the user's expectation from the LLDP output
                    should_include = True
                    print(f"    Core switch: including connection - Port {entry_data['local_port']} -> {remote_system}")
                else:
                    # For edge switches, only show connections to core/distribution switches
                    is_remote_core = any(pattern in remote_system.lower() for pattern in core_patterns)
                    if is_remote_core:
                        should_include = True
                        print(f"    Edge switch: including core connection - Port {entry_data['local_port']} -> {remote_system}")
                    else:
                        print(f"    Edge switch: skipping non-core connection - Port {entry_data['local_port']} -> {remote_system}")
                
                if should_include:
                    remote_port = self._get_lldp_remote_port_desc(switch_ip, entry_data)
                    if remote_port and remote_port != "Unknown":
                        entry_data['remote_port'] = remote_port
                    else:
                        entry_data['remote_port'] = "Unknown"
                    
                    uplink_ports.append({
                        'local_port': entry_data['local_port'],
                        'remote_system': entry_data['remote_system_name'],
                        'remote_port': entry_data['remote_port']
                    })
            
            print(f"    Found {len(uplink_ports)} verified LLDP uplink connections")
            
        except Exception as e:
            print(f"    Error discovering LLDP uplinks: {e}")
            return []
        
        return uplink_ports
    
    def _get_lldp_remote_port_desc(self, switch_ip, entry_data):
        """Get remote port description for LLDP entry"""
        try:
            # Build OID for remote port description
            port_desc_oid = f"1.0.8802.1.1.2.1.4.1.1.8.{entry_data['time_mark']}.{entry_data['local_port']}.{entry_data['remote_index']}"
            
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(port_desc_oid))
            ):
                
                if not errorIndication and not errorStatus:
                    for varBind in varBinds:
                        port_desc = self._decode_snmp_octet_string(varBind[1])
                        if port_desc and port_desc != 'No Such Instance currently exists at this OID' and port_desc != 'Unknown':
                            return port_desc
            
            # Try remote port ID as backup
            port_id_oid = f"1.0.8802.1.1.2.1.4.1.1.7.{entry_data['time_mark']}.{entry_data['local_port']}.{entry_data['remote_index']}"
            
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(port_id_oid))
            ):
                
                if not errorIndication and not errorStatus:
                    for varBind in varBinds:
                        port_id = self._decode_snmp_octet_string(varBind[1])
                        if port_id and port_id != 'No Such Instance currently exists at this OID' and port_id != 'Unknown':
                            return port_id
            
            # Try remote port subtype as another backup
            port_subtype_oid = f"1.0.8802.1.1.2.1.4.1.1.4.{entry_data['time_mark']}.{entry_data['local_port']}.{entry_data['remote_index']}"
            
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(port_subtype_oid))
            ):
                
                if not errorIndication and not errorStatus:
                    for varBind in varBinds:
                        port_subtype = self._decode_snmp_octet_string(varBind[1])
                        if port_subtype and port_subtype != 'No Such Instance currently exists at this OID' and port_subtype != 'Unknown':
                            return f"Port-{port_subtype}"
        
        except Exception as e:
            print(f"    Error getting remote port description: {e}")
        
        # Return a more descriptive fallback based on the remote index
        return f"Port-{entry_data['remote_index']}"
    
    def is_fiber_port(self, port_description, port_number):
        """Determine if a port is likely a fiber port based ONLY on description"""
        port_desc_lower = port_description.lower()
        
        # Check for exclude keywords first - if any exclude keyword is found, it's NOT fiber
        has_exclude_keyword = any(keyword in port_desc_lower for keyword in self.exclude_keywords)
        if has_exclude_keyword:
            return False
        
        # Check description for fiber keywords from config
        has_fiber_keyword = any(keyword in port_desc_lower for keyword in self.fiber_keywords)
        
        # It's a fiber port ONLY if it has fiber keywords and no exclude keywords
        return has_fiber_keyword
    
    def _get_actual_port_number(self, switch_ip, port_number, switch_model):
        """Get the actual port number for SNMP queries (handle Allied Telesis mapping)"""
        # Allied Telesis switches use port numbers 5001-5052 instead of 1-52
        if 'allied' in switch_model.lower() or 'telesis' in switch_model.lower():
            return 5000 + int(port_number)
        return port_number
    
    def check_port_status(self, switch_ip, port_number, switch_model="Unknown"):
        """Check if a specific port is up or down"""
        try:
            # Get actual port number for this switch type
            actual_port = self._get_actual_port_number(switch_ip, port_number, switch_model)
            
            # OID for interface operational status (1.3.6.1.2.1.2.2.1.8)
            oid = f"1.3.6.1.2.1.2.2.1.8.{actual_port}"
            
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid))):
                
                if errorIndication:
                    return False, f"SNMP Error: {errorIndication}"
                elif errorStatus:
                    return False, f"SNMP Error: {errorStatus}"
                else:
                    for varBind in varBinds:
                        status_value = varBind[1]
                        # Handle different data types (int, bytes, etc.)
                        try:
                            # Handle different SNMP data types
                            if hasattr(status_value, 'asNumbers'):
                                # pysnmp Integer object
                                status = int(status_value)
                            elif isinstance(status_value, bytes):
                                # Handle empty bytes
                                if len(status_value) == 0:
                                    return False, "No Data"
                                status = int(status_value.decode('utf-8', errors='ignore'))
                            elif isinstance(status_value, str):
                                # Handle string values
                                if status_value.strip() == '':
                                    return False, "No Data"
                                status = int(status_value)
                            else:
                                status = int(status_value)
                            # 1 = up, 2 = down
                            return status == 1, "Up" if status == 1 else "Down"
                        except (ValueError, TypeError) as e:
                            # For Allied Telesis, try to get status from ifAdminStatus instead
                            try:
                                admin_oid = f"1.3.6.1.2.1.2.2.1.7.{port_number}"
                                for (adminError, adminStatus, adminIndex, adminBinds) in getCmd(
                                    SnmpEngine(),
                                    CommunityData(self.snmp_community),
                                    UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
                                    ContextData(),
                                    ObjectType(ObjectIdentity(admin_oid))):
                                    
                                    if not adminError and not adminStatus:
                                        for adminBind in adminBinds:
                                            admin_value = adminBind[1]
                                            if hasattr(admin_value, 'asNumbers'):
                                                admin_status = int(admin_value)
                                            elif isinstance(admin_value, bytes) and len(admin_value) > 0:
                                                admin_status = int(admin_value.decode('utf-8', errors='ignore'))
                                            else:
                                                admin_status = int(admin_value)
                                            # If admin is up, assume operational is up
                                            return admin_status == 1, "Up" if admin_status == 1 else "Down"
                            except:
                                pass
                            return False, "Error"
                        
        except Exception as e:
            return False, f"Error: {e}"
        
        return False, "No response"
    
    def get_port_description(self, switch_ip, port_number, switch_model="Unknown"):
        """Get port description to see what's connected"""
        try:
            # Get actual port number for this switch type
            actual_port = self._get_actual_port_number(switch_ip, port_number, switch_model)
            
            # OID for interface description (1.3.6.1.2.1.2.2.1.2)
            oid = f"1.3.6.1.2.1.2.2.1.2.{actual_port}"
            
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid))):
                
                if errorIndication or errorStatus:
                    return f"Port {port_number}"
                else:
                    for varBind in varBinds:
                        description = str(varBind[1])
                        # Return the port description as-is (e.g., "1/A9" for core switches)
                        return description if description else f"Port {port_number}"
                        
        except Exception as e:
            return f"Error: {e}"
        
        return f"Port {port_number}"
    
    def get_lldp_neighbor_info(self, switch_ip, port_number):
        """Get LLDP neighbor information for a specific port"""
        try:
            # LLDP Remote System Name (1.0.8802.1.1.2.1.4.1.1.9)
            lldp_sys_name_oid = f"1.0.8802.1.1.2.1.4.1.1.9.{port_number}"
            # LLDP Remote Port ID (1.0.8802.1.1.2.1.4.1.1.7)
            lldp_port_id_oid = f"1.0.8802.1.1.2.1.4.1.1.7.{port_number}"
            # LLDP Remote Chassis ID (1.0.8802.1.1.2.1.4.1.1.5)
            lldp_chassis_id_oid = f"1.0.8802.1.1.2.1.4.1.1.5.{port_number}"
            
            neighbor_info = {}
            
            # Get system name
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(lldp_sys_name_oid))):
                
                if not errorIndication and not errorStatus:
                    for varBind in varBinds:
                        neighbor_info['system_name'] = str(varBind[1])
                        break
            
            # Get port ID
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(lldp_port_id_oid))):
                
                if not errorIndication and not errorStatus:
                    for varBind in varBinds:
                        neighbor_info['port_id'] = str(varBind[1])
                        break
            
            # Get chassis ID
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(lldp_chassis_id_oid))):
                
                if not errorIndication and not errorStatus:
                    for varBind in varBinds:
                        neighbor_info['chassis_id'] = str(varBind[1])
                        break
            
            if neighbor_info:
                return f"{neighbor_info.get('system_name', 'Unknown')} - Port {neighbor_info.get('port_id', 'Unknown')}"
            else:
                return "No LLDP neighbor"
                        
        except Exception as e:
            return f"LLDP Error: {e}"
    
    def get_cdp_neighbor_info(self, switch_ip, port_number):
        """Get CDP neighbor information as fallback"""
        try:
            # CDP Device ID (1.3.6.1.4.1.9.9.23.1.2.1.1.6)
            cdp_device_oid = f"1.3.6.1.4.1.9.9.23.1.2.1.1.6.{port_number}"
            # CDP Port ID (1.3.6.1.4.1.9.9.23.1.2.1.1.7)
            cdp_port_oid = f"1.3.6.1.4.1.9.9.23.1.2.1.1.7.{port_number}"
            
            neighbor_info = {}
            
            # Get device ID
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(cdp_device_oid))):
                
                if not errorIndication and not errorStatus:
                    for varBind in varBinds:
                        neighbor_info['device_id'] = str(varBind[1])
                        break
            
            # Get port ID
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(self.snmp_community),
                UdpTransportTarget((switch_ip, 161), timeout=3, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(cdp_port_oid))):
                
                if not errorIndication and not errorStatus:
                    for varBind in varBinds:
                        neighbor_info['port_id'] = str(varBind[1])
                        break
            
            if neighbor_info:
                return f"{neighbor_info.get('device_id', 'Unknown')} - Port {neighbor_info.get('port_id', 'Unknown')}"
            else:
                return "No CDP neighbor"
                        
        except Exception as e:
            return f"CDP Error: {e}"
    
    def monitor_switch_uplink_ports(self, switch):
        """Monitor uplink ports for a single switch using LLDP"""
        print(f"Monitoring uplink ports for {switch['ip']} ({switch['model']})...")
        
        try:
            # Discover LLDP uplink connections with timeout
            uplink_connections = self.discover_uplink_ports(switch['ip'], switch['model'], switch['hostname'])
            
            if not uplink_connections:
                print(f"  No LLDP uplink connections found on {switch['ip']}")
                return []
            
            uplink_data = []
            
            for connection in uplink_connections:
                local_port = connection['local_port']
                remote_system = connection['remote_system']
                remote_port = connection['remote_port']
                
                print(f"  Checking uplink port {local_port}...", end=" ")
                
                # Check port status with timeout
                is_up, status = self.check_port_status(switch['ip'], local_port, switch['model'])
                
                uplink_data.append({
                    'Switch_IP': switch['ip'],
                    'Switch_Model': switch['model'],
                    'Switch_Hostname': switch['hostname'],
                    'Port_Number': local_port,
                    'Status': status,
                    'Is_Up': is_up,
                    'Connected_To': remote_system,
                    'Connected_Port': remote_port,
                    'Timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                })
                
                print(f"{status} -> {remote_system}:{remote_port}")
            
            return uplink_data
            
        except Exception as e:
            print(f"  Error monitoring {switch['ip']}: {e}")
            print(f"  Skipping {switch['ip']} due to error - continuing with next switch...")
            return []
    
    def save_to_csv(self, uplink_data):
        """Save uplink monitoring data to CSV"""
        timestamp = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
        filename = f"Switch Uplink Monitor-{timestamp}.csv"
        filepath = self.results_dir / filename
        
        fieldnames = [
            'Switch_IP', 'Switch_Model', 'Switch_Hostname', 'Port_Number', 
            'Status', 'Is_Up', 'Connected_To', 'Connected_Port', 'Timestamp'
        ]
        
        try:
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(uplink_data)
            
            print(f"\nResults saved to: {filepath}")
            return filepath
            
        except Exception as e:
            print(f"Error saving CSV file: {e}")
            return None
    
    def run_monitoring(self):
        """Run uplink monitoring for all switches"""
        print("=== Switch Uplink Port Monitor ===")
        print("Monitors uplink ports using verified LLDP data only")
        print("Shows actual connections to core/distribution switches")
        print()
        
        # Check for Switch IP Scanner CSV
        csv_file = self.find_latest_switch_scanner_csv()
        
        # Load switches from CSV
        switches = self.load_switches_from_csv(csv_file)
        
        if not switches:
            print("No switches found in CSV file!")
            return
        
        print(f"Monitoring uplink ports for {len(switches)} switches...")
        print()
        
        all_uplink_data = []
        
        for switch in switches:
            try:
                print(f"Monitoring {switch['ip']} ({switch['model']})...")
                
                # Monitor with basic timeout handling
                uplink_data = self.monitor_switch_uplink_ports(switch)
                all_uplink_data.extend(uplink_data)
                
                print()
            except TimeoutError as e:
                print(f"  {e}")
                print(f"  Skipping {switch['ip']} due to timeout - continuing with next switch...")
                print()
            except Exception as e:
                print(f"  Error monitoring {switch['ip']}: {e}")
                print(f"  Skipping {switch['ip']} due to error - continuing with next switch...")
                print()
        
        # Save results to CSV
        if all_uplink_data:
            self.save_to_csv(all_uplink_data)
            
            # Show summary
            print("=== Uplink Port Monitoring Summary ===")
            total_ports = len(all_uplink_data)
            up_ports = sum(1 for port in all_uplink_data if port['Is_Up'])
            down_ports = total_ports - up_ports
            
            print(f"Total uplink ports monitored: {total_ports}")
            print(f"Ports UP: {up_ports}")
            print(f"Ports DOWN: {down_ports}")
            
            # Show up ports with connections
            up_ports_list = [port for port in all_uplink_data if port['Is_Up']]
            if up_ports_list:
                print("\nUP uplink ports with connections:")
                for port in up_ports_list:
                    print(f"  {port['Switch_IP']} ({port['Switch_Model']}) - Port {port['Port_Number']} -> {port['Connected_To']}:{port['Connected_Port']}")
            
            # Show down ports
            down_ports_list = [port for port in all_uplink_data if not port['Is_Up']]
            if down_ports_list:
                print("\nDOWN uplink ports:")
                for port in down_ports_list:
                    print(f"  {port['Switch_IP']} ({port['Switch_Model']}) - Port {port['Port_Number']}")
        else:
            print("No uplink port data collected!")

def main():
    """Main function"""
    try:
        monitor = SwitchUplinkMonitor()
        monitor.run_monitoring()
        
        print("\nSwitch Uplink Monitor completed!")
        input("Press Enter to continue...")
        
    except KeyboardInterrupt:
        print("\nMonitoring interrupted by user")
    except Exception as e:
        print(f"Error: {e}")
        input("Press Enter to continue...")

if __name__ == "__main__":
    main()
