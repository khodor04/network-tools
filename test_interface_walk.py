#!/usr/bin/env python3
"""
Test script to walk interfaces properly
"""

from pysnmp.hlapi import *

def test_interface_walk(switch_ip, community='public'):
    """Test walking interfaces with different approaches"""
    print(f"Testing interface walk for {switch_ip}...")
    
    # Try different OIDs
    oids_to_test = [
        '1.3.6.1.2.1.2.2.1.2',  # ifDescr
        '1.3.6.1.2.1.2.2.1.1',  # ifIndex
        '1.3.6.1.2.1.2.2.1.3',  # ifType
    ]
    
    for oid in oids_to_test:
        print(f"\nTesting OID: {oid}")
        try:
            port_count = 0
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                CommunityData(community),
                UdpTransportTarget((switch_ip, 161), timeout=5, retries=1),
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
                lexicographicMode=False):
                
                if errorIndication:
                    print(f"  Error indication: {errorIndication}")
                    break
                elif errorStatus:
                    print(f"  Error status: {errorStatus}")
                    break
                else:
                    for varBind in varBinds:
                        oid_str, value = varBind
                        port_num = int(str(oid_str).split('.')[-1])
                        port_desc = str(value)
                        
                        print(f"  Port {port_num}: {port_desc}")
                        port_count += 1
                        
                        # Limit to first 10 ports for testing
                        if port_count >= 10:
                            break
                    break
                        
        except Exception as e:
            print(f"  Error: {e}")
        
        print(f"  Total ports found: {port_count}")

if __name__ == "__main__":
    # Test with one switch first
    test_interface_walk('192.0.2.1')
