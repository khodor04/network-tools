#!/usr/bin/env python3
"""
Test script to check higher port numbers that might be SFP/uplink ports
"""

from pysnmp.hlapi import *

def test_high_ports(switch_ip, community='public'):
    """Test higher port numbers that might be SFP/uplink ports"""
    print(f"Testing high port numbers for {switch_ip}...")
    
    try:
        port_count = 0
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity('1.3.6.1.2.1.2.2.1.2')),  # ifDescr
            lexicographicMode=False):
            
            if errorIndication:
                print(f"Error indication: {errorIndication}")
                break
            elif errorStatus:
                print(f"Error status: {errorStatus}")
                break
            else:
                for varBind in varBinds:
                    oid_str, value = varBind
                    port_num = int(str(oid_str).split('.')[-1])
                    port_desc = str(value)
                    
                    # Only show ports that might be SFP/uplink (higher numbers or specific patterns)
                    if (port_num > 100 or 
                        'sfp' in port_desc.lower() or 
                        'uplink' in port_desc.lower() or
                        'fiber' in port_desc.lower() or
                        'gigabit' in port_desc.lower() or
                        '10g' in port_desc.lower() or
                        'trunk' in port_desc.lower()):
                        print(f"Port {port_num}: '{port_desc}'")
                        port_count += 1
                    
                    # Limit to first 50 interesting ports
                    if port_count >= 50:
                        break
                        
        print(f"Total interesting ports found: {port_count}")
                        
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    # Test with a few switches
    test_switches = ['192.0.2.1', '192.0.2.11', '192.0.2.101']
    
    for switch in test_switches:
        test_high_ports(switch)
        print("-" * 50)
