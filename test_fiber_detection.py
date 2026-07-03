#!/usr/bin/env python3
"""
Test script to see what ports would be detected as fiber
"""

from pysnmp.hlapi import *

def test_fiber_detection(switch_ip, community='public'):
    """Test fiber port detection logic"""
    print(f"Testing fiber detection for {switch_ip}...")
    
    # Fiber keywords from config
    fiber_keywords = ['fiber','sfp','sfp+','xfp','gigabit','10g','40g','100g','uplink','trunk','backbone','core','distribution','optical','fiber optic','fiber-optic','fiberoptic']
    exclude_keywords = ['ethernet','copper','rj45','utp','stp','cable','loopback','management','trunk','vlan','encapsulation','unit','switch']
    
    def is_fiber_port(port_description, port_number):
        """Determine if a port is likely a fiber port based ONLY on description"""
        port_desc_lower = port_description.lower()
        
        # Check for exclude keywords first - if any exclude keyword is found, it's NOT fiber
        has_exclude_keyword = any(keyword in port_desc_lower for keyword in exclude_keywords)
        if has_exclude_keyword:
            return False
        
        # Check description for fiber keywords from config
        has_fiber_keyword = any(keyword in port_desc_lower for keyword in fiber_keywords)
        
        # It's a fiber port ONLY if it has fiber keywords and no exclude keywords
        return has_fiber_keyword
    
    try:
        port_count = 0
        fiber_ports = []
        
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
                    
                    is_fiber = is_fiber_port(port_desc, port_num)
                    print(f"Port {port_num}: '{port_desc}' -> {'FIBER' if is_fiber else 'NOT FIBER'}")
                    
                    if is_fiber:
                        fiber_ports.append(port_num)
                    
                    port_count += 1
                    
                    # Limit to first 20 ports for testing
                    if port_count >= 20:
                        break
                        
        print(f"\nTotal ports found: {port_count}")
        print(f"Fiber ports detected: {fiber_ports}")
                        
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    # Test with a few switches
    test_switches = ['192.0.2.1', '192.0.2.11', '192.0.2.101']
    
    for switch in test_switches:
        test_fiber_detection(switch)
        print("-" * 50)
