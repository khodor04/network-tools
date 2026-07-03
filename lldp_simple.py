#!/usr/bin/env python3
from pysnmp.hlapi import *
import sys

# LLDP OIDs
OID_SYSNAME   = "1.0.8802.1.1.2.1.4.1.1.9"  # lldpRemSysName
OID_PORTDESC  = "1.0.8802.1.1.2.1.4.1.1.8"  # lldpRemPortDesc

# IF-MIB OIDs for ifIndex -> name mapping
OID_IFNAME    = "1.3.6.1.2.1.31.1.1.1.1"    # ifName.<ifIndex>
OID_IFDESCR   = "1.3.6.1.2.1.2.2.1.2"       # ifDescr.<ifIndex> (fallback)

def snmp_walk(ip, community, oid, timeout=5, retries=1):
    it = nextCmd(
        SnmpEngine(),
        CommunityData(community),
        UdpTransportTarget((ip, 161), timeout=timeout, retries=retries),
        ContextData(),
        ObjectType(ObjectIdentity(oid)),
        lexicographicMode=False
    )
    for errInd, errStat, errIdx, varBinds in it:
        if errInd:
            raise RuntimeError(f"SNMP error: {errInd}")
        if errStat:
            raise RuntimeError(f"SNMP status: {errStat.prettyPrint()}")
        for oid_obj, val in varBinds:
            yield str(oid_obj), str(val)

def get_ifindex_to_name(ip, community):
    """Build {ifIndex:int -> ifName/ifDescr:str}"""
    mapping = {}
    # Try ifName first
    for oid, val in snmp_walk(ip, community, OID_IFNAME):
        # OID_IFNAME.<ifIndex>
        parts = oid.split(".")
        if not parts: 
            continue
        try:
            ifindex = int(parts[-1])
            name = val.strip().strip('"').strip("'")
            if name:
                mapping[ifindex] = name
        except ValueError:
            pass
    # Fallback with ifDescr where missing/empty
    for oid, val in snmp_walk(ip, community, OID_IFDESCR):
        parts = oid.split(".")
        if not parts:
            continue
        try:
            ifindex = int(parts[-1])
            if ifindex not in mapping or not mapping[ifindex]:
                name = val.strip().strip('"').strip("'")
                if name:
                    mapping[ifindex] = name
        except ValueError:
            pass
    return mapping

def lldp_local_to_remote_with_names(ip, community="public"):
    """
    Returns list of rows:
      {'localIndex': int, 'localIf': '1/A11', 'remoteSys': 'IDF-G-4', 'remotePort': '1/A11'}
    """
    # 1) Build local ifIndex -> ifName map
    ifmap = get_ifindex_to_name(ip, community)

    # 2) Walk lldpRemSysName
    sysname_rows = {}  # key=(localPortNum, remIndex) -> remoteSysName
    for oid, val in snmp_walk(ip, community, OID_SYSNAME):
        parts = oid.split(".")
        if len(parts) < 3:
            continue
        try:
            remIndex = int(parts[-1])
            localPort = int(parts[-2])   # this is ifIndex
            sysname_rows[(localPort, remIndex)] = val.strip().strip('"').strip("'")
        except ValueError:
            pass

    # 3) Walk lldpRemPortDesc and join
    rows = []
    for oid, val in snmp_walk(ip, community, OID_PORTDESC):
        parts = oid.split(".")
        if len(parts) < 3:
            continue
        try:
            remIndex = int(parts[-1])
            localPort = int(parts[-2])  # ifIndex again
        except ValueError:
            continue

        remote_portdesc = val.strip().strip('"').strip("'")
        remote_sysname  = sysname_rows.get((localPort, remIndex), "")
        local_ifname    = ifmap.get(localPort, f"if{localPort}")

        rows.append({
            "localIndex": localPort,
            "localIf": local_ifname,
            "remoteSys": remote_sysname,
            "remotePort": remote_portdesc
        })

    # Optional: sort by the numeric ifIndex to keep output stable
    rows.sort(key=lambda r: r["localIndex"])
    return rows

def main():
    if len(sys.argv) < 2:
        print("Usage: python lldp_simple.py <switch_ip> [community]")
        sys.exit(1)

    ip = sys.argv[1]
    community = sys.argv[2] if len(sys.argv) > 2 else "public"

    try:
        rows = lldp_local_to_remote_with_names(ip, community)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(2)

    if not rows:
        print("No LLDP entries found.")
        return

    # Print compact “localIf → remoteSys on remotePort”
    for r in rows:
        print(f"{r['localIf']} → Neighbor {r['remoteSys'] or '(unknown)'} on {r['remotePort'] or '(unknown)'}")

if __name__ == "__main__":
    main()
