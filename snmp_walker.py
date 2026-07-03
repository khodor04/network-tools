#!/usr/bin/env python3
"""
SNMP Walker Tool
Python-based replacement for snmpwalk command
"""

import sys
import argparse
from pysnmp.hlapi import *

def snmp_walk(host, community, oid, port=161, timeout=5, retries=1):
    """Perform SNMP walk on specified OID"""
    print(f"SNMP Walk of OID: {oid}")
    print(f"Target Host: {host}")
    print(f"SNMP Version: 2c")
    print(f"Community: {community}")
    print("=" * 80)
    
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((host, port), timeout=timeout, retries=retries),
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
                    print(f"{oid_str} = {value}")
        
        print("End of Data")
        
    except Exception as e:
        print(f"Exception: {e}")

def snmp_get(host, community, oid, port=161, timeout=5, retries=1):
    """Perform SNMP get on specified OID"""
    print(f"SNMP Get of OID: {oid}")
    print(f"Target Host: {host}")
    print(f"SNMP Version: 2c")
    print(f"Community: {community}")
    print("=" * 80)
    
    try:
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((host, port), timeout=timeout, retries=retries),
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
                    print(f"{oid_str} = {value}")
        
        print("End of Data")
        
    except Exception as e:
        print(f"Exception: {e}")

def main():
    parser = argparse.ArgumentParser(description='SNMP Walker Tool - Python replacement for snmpwalk')
    parser.add_argument('-v', '--version', choices=['1', '2c', '3'], default='2c', help='SNMP version')
    parser.add_argument('-c', '--community', default='public', help='SNMP community string')
    parser.add_argument('-p', '--port', type=int, default=161, help='SNMP port')
    parser.add_argument('-t', '--timeout', type=int, default=5, help='SNMP timeout in seconds')
    parser.add_argument('-r', '--retries', type=int, default=1, help='Number of retries')
    parser.add_argument('host', help='Target host IP address')
    parser.add_argument('oid', help='OID to walk (e.g., .1.3.6.1.2.1.1)')
    parser.add_argument('--get', action='store_true', help='Use GET instead of WALK')
    
    args = parser.parse_args()
    
    # Ensure OID starts with a dot
    if not args.oid.startswith('.'):
        args.oid = '.' + args.oid
    
    if args.get:
        snmp_get(args.host, args.community, args.oid, args.port, args.timeout, args.retries)
    else:
        snmp_walk(args.host, args.community, args.oid, args.port, args.timeout, args.retries)

if __name__ == "__main__":
    main()
