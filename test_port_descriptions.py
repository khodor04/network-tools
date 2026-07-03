#!/usr/bin/env python3
"""
Test script to see what port descriptions we get from switches
"""

from pysnmp.hlapi import *
import configparser

def test_port_descriptions(switch_ip, community='public'):
    """Test what port descriptions we get from a switch"""
    print(f"Testing port descriptions for {switch_ip}...")
    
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
                    
                    print(f"Port {port_num}: {port_desc}")
                    port_count += 1
                    
                    # Limit to first 20 ports for testing
                    if port_count >= 20:
                        break
                break
                        
    except Exception as e:
        print(f"Error: {e}")
    
    print(f"Total ports found: {port_count}")

if __name__ == "__main__":
    # Test with a few switches
    test_switches = ['192.0.2.1', '192.0.2.11', '192.0.2.101']
    
    for switch in test_switches:
        test_port_descriptions(switch)
        print("-" * 50)
