#!/usr/bin/env python3
"""
Quick OID Test Tool
Simple command-line tool for testing SNMP OIDs
"""

import sys
from pysnmp.hlapi import *

def decode_snmp_octet_string(octet_string_value):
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
        
        # For ARP table MAC addresses, format as colon-separated hex
        if len(raw_bytes) == 6:
            mac_parts = [f"{b:02x}" for b in raw_bytes]
            return ":".join(mac_parts).upper()
        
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
        
        # Try to interpret as hex string and convert to MAC if appropriate
        try:
            hex_str = raw_bytes.hex()
            if len(hex_str) == 12:  # MAC address length
                return ":".join([hex_str[i:i+2] for i in range(0, 12, 2)]).upper()
            elif len(hex_str) == 6:  # 3-byte MAC (truncated)
                return ":".join([hex_str[i:i+2] for i in range(0, 6, 2)]).upper()
        except:
            pass
        
        # Try to clean up hex representation
        try:
            hex_str = raw_bytes.hex()
            # If it's a reasonable length hex string, try to format it
            if 6 <= len(hex_str) <= 20:
                # Try to format as MAC address
                if len(hex_str) == 12:
                    return ":".join([hex_str[i:i+2] for i in range(0, 12, 2)]).upper()
                elif len(hex_str) == 6:
                    return ":".join([hex_str[i:i+2] for i in range(0, 6, 2)]).upper()
                else:
                    # Just return the hex string
                    return hex_str.upper()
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

def decode_sys_services(value):
    """Convert sysServices number to readable switch type description"""
    try:
        services = int(value)
        
        # Define service layer flags
        PHYSICAL = 1      # Layer 1
        DATALINK = 2      # Layer 2  
        INTERNET = 4      # Layer 3
        END_TO_END = 8    # Layer 4
        APPLICATION = 16  # Layer 5-7
        
        # Check which layers are supported
        layers = []
        if services & PHYSICAL:
            layers.append("L1")
        if services & DATALINK:
            layers.append("L2")
        if services & INTERNET:
            layers.append("L3")
        if services & END_TO_END:
            layers.append("L4")
        if services & APPLICATION:
            layers.append("L5-7")
        
        # Determine switch type
        if services == 0:
            switch_type = "No Services"
        elif services == 2:
            switch_type = "Layer 2 Switch"
        elif services == 6:  # L1 + L2
            switch_type = "Layer 2 Switch"
        elif services == 14:  # L1 + L2 + L3
            switch_type = "Layer 3 Switch"
        elif services == 30:  # L1 + L2 + L3 + L4
            switch_type = "Layer 3+ Switch"
        elif services == 46:  # L1 + L2 + L3 + L4 + L5-7
            switch_type = "Full Stack Switch"
        elif services == 78:  # All services
            switch_type = "Core Switch (All Layers)"
        elif services == 74:  # L1 + L2 + L3 + L4
            switch_type = "Layer 3+ Switch"
        else:
            switch_type = f"Custom ({'+'.join(layers)})"
        
        return f"{services} ({switch_type})"
        
    except:
        return str(value)

def decode_snmp_value(value, oid_str=""):
    """Decode SNMP values with special handling for different data types"""
    try:
        # Handle ObjectIdentifier (sysObjectID, etc.) - convert to dot notation
        if hasattr(value, 'asTuple'):
            try:
                # This is an ObjectIdentifier, convert to dot notation
                oid_tuple = value.asTuple()
                return '.'.join(str(x) for x in oid_tuple)
            except:
                pass
        
        # Alternative method for ObjectIdentifier
        if hasattr(value, '__class__') and 'ObjectIdentifier' in str(value.__class__):
            try:
                oid_tuple = value.asTuple()
                return '.'.join(str(x) for x in oid_tuple)
            except:
                pass
        
        # Handle sysServices - convert to readable switch type
        if "1.3.6.1.2.1.1.7.0" in str(oid_str) or "sysServices" in str(oid_str):
            try:
                return decode_sys_services(value)
            except:
                pass
        
        # Handle time ticks (sysUpTime, etc.) - convert to readable format
        if "1.3.6.1.2.1.1.3.0" in str(oid_str) or "sysUpTime" in str(oid_str):
            try:
                # Time ticks are in hundredths of a second
                ticks = int(value)
                total_seconds = ticks // 100
                
                days = total_seconds // 86400
                hours = (total_seconds % 86400) // 3600
                minutes = (total_seconds % 3600) // 60
                seconds = total_seconds % 60
                
                if days > 0:
                    return f"{days}d {hours:02d}h {minutes:02d}m {seconds:02d}s"
                elif hours > 0:
                    return f"{hours:02d}h {minutes:02d}m {seconds:02d}s"
                elif minutes > 0:
                    return f"{minutes:02d}m {seconds:02d}s"
                else:
                    return f"{seconds:02d}s"
            except:
                pass
        
        # Handle integer values (Integer32, Counter32, etc.)
        try:
            # Try to convert to int directly
            num_value = int(value)
            
            # If it's a large number that could be a time tick, try to format it
            if num_value > 1000000:  # Likely a time tick
                total_seconds = num_value // 100
                days = total_seconds // 86400
                hours = (total_seconds % 86400) // 3600
                minutes = (total_seconds % 3600) // 60
                seconds = total_seconds % 60
                
                if days > 0:
                    return f"{days}d {hours:02d}h {minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                elif hours > 0:
                    return f"{hours:02d}h {minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                elif minutes > 0:
                    return f"{minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                else:
                    return f"{seconds:02d}s ({num_value} ticks)"
            else:
                return str(num_value)
        except:
            pass
        
        # Handle other integer values with asNumbers
        if hasattr(value, 'asNumbers'):
            try:
                num_value = int(value)
                # If it's a large number that could be a time tick, try to format it
                if num_value > 1000000:  # Likely a time tick
                    total_seconds = num_value // 100
                    days = total_seconds // 86400
                    hours = (total_seconds % 86400) // 3600
                    minutes = (total_seconds % 3600) // 60
                    seconds = total_seconds % 60
                    
                    if days > 0:
                        return f"{days}d {hours:02d}h {minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                    elif hours > 0:
                        return f"{hours:02d}h {minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                    elif minutes > 0:
                        return f"{minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                    else:
                        return f"{seconds:02d}s ({num_value} ticks)"
                else:
                    return str(num_value)
            except:
                pass
        
        # For other values, use the standard octet string decoding
        return decode_snmp_octet_string(value)
        
    except Exception as e:
        return "Unknown"

def quick_test(host, community, oid, op_type="get"):
    """Quick test of an OID"""
    print(f"\n{'='*60}")
    print(f"SNMP {op_type.upper()} Test")
    print(f"Host: {host}")
    print(f"Community: {community}")
    print(f"OID: {oid}")
    print(f"{'='*60}")
    
    try:
        if op_type == "walk":
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(community),
                UdpTransportTarget((host, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False):
                
                if errorIndication:
                    print(f"Error: {errorIndication}")
                    break
                elif errorStatus:
                    print(f"Error: {errorStatus}")
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        # Decode the value properly with time tick handling
                        decoded_value = decode_snmp_value(value, str(oid_str))
                        print(f"{oid_str} = {decoded_value}")
        else:  # get
            for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
                SnmpEngine(),
                CommunityData(community),
                UdpTransportTarget((host, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid))):
                
                if errorIndication:
                    print(f"Error: {errorIndication}")
                    break
                elif errorStatus:
                    print(f"Error: {errorStatus}")
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        # Decode the value properly with time tick handling
                        decoded_value = decode_snmp_value(value, str(oid_str))
                        print(f"{oid_str} = {decoded_value}")
        
        print("End of Data")
        
    except Exception as e:
        print(f"Exception: {e}")

def main():
    if len(sys.argv) < 3:
        print("Usage: python quick_oid_test.py <host_ip> <oid> [community] [get|walk]")
        print("Examples:")
        print("  python quick_oid_test.py 192.0.2.1 1.3.6.1.2.1.1.5.0")
        print("  python quick_oid_test.py 192.0.2.1 1.3.6.1.2.1.1 public get")
        print("  python quick_oid_test.py 192.0.2.1 1.0.8802.1.1.2.1.4.1.1.9 public walk")
        print("\nCommon OIDs:")
        print("  System Name: 1.3.6.1.2.1.1.5.0")
        print("  System Description: 1.3.6.1.2.1.1.1.0")
        print("  ARP Table: 1.3.6.1.2.1.4.22.1.2")
        print("  LLDP Neighbors: 1.0.8802.1.1.2.1.4.1.1.9")
        print("  Interfaces: 1.3.6.1.2.1.2.2.1.2")
        sys.exit(1)
    
    host = sys.argv[1]
    oid = sys.argv[2]
    community = sys.argv[3] if len(sys.argv) > 3 else "public"
    op_type = sys.argv[4] if len(sys.argv) > 4 else "get"
    
    # Ensure OID starts with a dot
    if not oid.startswith('.'):
        oid = '.' + oid
    
    quick_test(host, community, oid, op_type)

if __name__ == "__main__":
    main()
