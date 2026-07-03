#!/usr/bin/env python3
"""
Comprehensive OID Test for Switch IP Scanner
Tests all OIDs used by the Switch IP Scanner and shows what information each provides
"""

import sys
from pysnmp.hlapi import *

def test_oid(host, community, oid, description, oid_type="walk"):
    """Test a specific OID and display results"""
    print(f"\n{'='*80}")
    print(f"Testing: {description}")
    print(f"OID: {oid}")
    print(f"Host: {host}")
    print(f"Type: {oid_type.upper()}")
    print(f"{'='*80}")
    
    try:
        if oid_type == "walk":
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
                        print(f"{oid_str} = {value}")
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
                        print(f"{oid_str} = {value}")
        
        print("End of Data")
        
    except Exception as e:
        print(f"Exception: {e}")

def main():
    if len(sys.argv) != 3:
        print("Usage: python comprehensive_oid_test.py <host_ip> <community>")
        print("Example: python comprehensive_oid_test.py 192.0.2.200 public")
        sys.exit(1)
    
    host = sys.argv[1]
    community = sys.argv[2]
    
    print(f"Comprehensive OID Test for Switch IP Scanner")
    print(f"Target Host: {host}")
    print(f"SNMP Community: {community}")
    print(f"Testing all OIDs used by the Switch IP Scanner")
    
    # System Information OIDs (MIB-II Standard)
    print(f"\n{'#'*80}")
    print("SYSTEM INFORMATION OIDs (MIB-II Standard)")
    print(f"{'#'*80}")
    
    test_oid(host, community, "1.3.6.1.2.1.1.1.0", 
             "sysDescr - System Description (Device model, firmware, hardware)", "get")
    
    test_oid(host, community, "1.3.6.1.2.1.1.5.0", 
             "sysName - System Name (Hostname)", "get")
    
    test_oid(host, community, "1.3.6.1.2.1.1.4.0", 
             "sysContact - System Contact Information", "get")
    
    test_oid(host, community, "1.3.6.1.2.1.1.6.0", 
             "sysLocation - System Location", "get")
    
    test_oid(host, community, "1.3.6.1.2.1.1.7.0", 
             "sysServices - System Services", "get")
    
    test_oid(host, community, "1.3.6.1.2.1.1.3.0", 
             "sysUpTime - System Uptime", "get")
    
    # ARP Table OIDs (MIB-II Standard)
    print(f"\n{'#'*80}")
    print("ARP TABLE OIDs (MIB-II Standard)")
    print(f"{'#'*80}")
    
    test_oid(host, community, "1.3.6.1.2.1.4.22.1.2", 
             "ipNetToMediaPhysAddress - ARP Table MAC Addresses", "walk")
    
    test_oid(host, community, "1.3.6.1.2.1.4.22.1.3", 
             "ipNetToMediaNetAddress - ARP Table IP Addresses", "walk")
    
    # LLDP OIDs (IEEE 802.1AB Standard)
    print(f"\n{'#'*80}")
    print("LLDP OIDs (IEEE 802.1AB Standard)")
    print(f"{'#'*80}")
    
    test_oid(host, community, "1.0.8802.1.1.2.1.4.1.1.9", 
             "lldpRemSysName - LLDP Remote System Names", "walk")
    
    test_oid(host, community, "1.0.8802.1.1.2.1.4.1.1.7", 
             "lldpRemPortId - LLDP Remote Port IDs", "walk")
    
    test_oid(host, community, "1.0.8802.1.1.2.1.4.1.1.5", 
             "lldpRemChassisId - LLDP Remote Chassis IDs", "walk")
    
    test_oid(host, community, "1.0.8802.1.1.2.1.4.1.1.8", 
             "lldpRemPortDesc - LLDP Remote Port Descriptions", "walk")
    
    test_oid(host, community, "1.0.8802.1.1.2.1.4.1.1.4", 
             "lldpRemPortSubType - LLDP Remote Port Subtypes", "walk")
    
    # Interface Information OIDs (MIB-II Standard)
    print(f"\n{'#'*80}")
    print("INTERFACE INFORMATION OIDs (MIB-II Standard)")
    print(f"{'#'*80}")
    
    test_oid(host, community, "1.3.6.1.2.1.2.2.1.2", 
             "ifDescr - Interface Descriptions", "walk")
    
    test_oid(host, community, "1.3.6.1.2.1.2.2.1.7", 
             "ifAdminStatus - Interface Administrative Status", "walk")
    
    test_oid(host, community, "1.3.6.1.2.1.2.2.1.8", 
             "ifOperStatus - Interface Operational Status", "walk")
    
    print(f"\n{'#'*80}")
    print("TEST COMPLETED")
    print(f"{'#'*80}")
    print("\nSummary of OIDs tested:")
    print("1. System Information: sysDescr, sysName, sysContact, sysLocation, sysServices, sysUpTime")
    print("2. ARP Table: ipNetToMediaPhysAddress, ipNetToMediaNetAddress")
    print("3. LLDP: lldpRemSysName, lldpRemPortId, lldpRemChassisId, lldpRemPortDesc, lldpRemPortSubType")
    print("4. Interface Info: ifDescr, ifAdminStatus, ifOperStatus")
    print("\nThese are the OIDs used by the Switch IP Scanner to gather device information.")

if __name__ == "__main__":
    main()
