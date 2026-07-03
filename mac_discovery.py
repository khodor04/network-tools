#!/usr/bin/env python3
"""
MAC Address Discovery Module
- Robust VLAN-aware MAC-to-port mapping (Q-BRIDGE-MIB -> BRIDGE-MIB fallback)
- ARP table from ipNetToPhysical (new) with ipNetToMedia (legacy) fallback
- Vendor lookup via OUI CSV
- LLDP/CDP neighbor names mapped to local ifIndex
"""

import csv
import os
import re
import socket
import sys
from typing import Dict, List, Tuple, Any

from pysnmp.hlapi import *  # noqa


# ----------------------------
# Helpers: MAC normalization
# ----------------------------
def _to_octets(val) -> bytes:
    """Return bytes for pysnmp values that are OctetString-like or ascii str."""
    # pysnmp OctetString has .asOctets()
    if hasattr(val, "asOctets"):
        return val.asOctets()
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    if isinstance(val, str):
        return val.encode("latin-1", errors="ignore")
    # last resort: try to bytes()
    try:
        return bytes(val)
    except Exception:
        return b""


def normalize_mac_bytes(mac: bytes) -> str:
    """AA:BB:CC:DD:EE:FF from raw bytes."""
    h = mac.hex().upper()
    if len(h) < 12:
        h = h.zfill(12)
    return ":".join(h[i:i+2] for i in range(0, 12, 2))


def normalize_mac_str(s: str) -> str:
    """Normalize text MACs like 'aabb.ccdd.eeff', 'AA-BB-CC...' to 'AA:BB:CC:DD:EE:FF'."""
    s = s.strip().upper()
    s = s.replace("-", "").replace(":", "").replace(".", "")
    s = re.sub(r"\s+", "", s)
    if len(s) < 12:
        s = s.zfill(12)
    return ":".join(s[i:i+2] for i in range(0, 12, 2))


def format_mac_address(mac_bytes_or_str):
    """Backwards-compatible wrapper around normalize helpers."""
    if isinstance(mac_bytes_or_str, (bytes, bytearray)):
        return normalize_mac_bytes(mac_bytes_or_str)
    return normalize_mac_str(str(mac_bytes_or_str))


def get_mac_oui(mac_address: str) -> str:
    """Return 'AA:BB:CC' OUI key."""
    mac_norm = normalize_mac_str(mac_address)
    return mac_norm[:8]


# ----------------------------
# OUI DB
# ----------------------------
def load_mac_oui_database() -> Dict[str, str]:
    """Load OUI CSV(s) if present. Supports two formats:
    - OUI,Vendor
    - MAC Prefix,Vendor Name (from vendors_names.py)
    Keys stored as 'AA:BB:CC'.
    """
    oui_database: Dict[str, str] = {}

    # Determine base directory - same logic as other tools
    if getattr(sys, 'frozen', False):
        # Running as executable
        base_dir = os.path.dirname(sys.executable)
        results_base = os.path.join(base_dir, 'results')
    else:
        # Running as script
        base_dir = os.path.dirname(__file__)
        results_base = os.path.join(os.path.dirname(base_dir), 'results')
    
    vendor_dirs = [
        os.path.join(results_base, "Vendors Names"),
        os.path.join(results_base, "Vendors Names", "csv"),
        os.path.join(base_dir, "results", "Vendors Names"),
        os.path.join(base_dir, "dist", "results", "Vendors Names"),
        os.path.join(os.path.dirname(base_dir), "results", "Vendors Names"),
        os.path.join(base_dir, "results", "Vendors Names", "csv"),
        os.path.join(base_dir, "dist", "results", "Vendors Names", "csv"),
        os.path.join(os.path.dirname(base_dir), "results", "Vendors Names", "csv"),
    ]

    # Find the single newest CSV file across all directories
    newest_file = None
    newest_time = 0
    
    for vendor_dir in vendor_dirs:
        if not os.path.isdir(vendor_dir):
            continue
        try:
            csv_files = [
                f for f in (os.path.join(vendor_dir, fn) for fn in os.listdir(vendor_dir) if fn.lower().endswith('.csv'))
                if "Vendors" in os.path.basename(f)
            ]
            for filepath in csv_files:
                file_time = os.path.getmtime(filepath)
                if file_time > newest_time:
                    newest_time = file_time
                    newest_file = filepath
        except Exception:
            continue

    if newest_file:
        print(f"Loading vendor database from: {os.path.basename(newest_file)}")
        try:
            with open(newest_file, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                # Detect columns
                headers = [h.strip() for h in (reader.fieldnames or [])]
                has_simple = ("OUI" in headers and "Vendor" in headers)
                has_names = ("MAC Prefix" in headers and "Vendor Name" in headers)

                if not (has_simple or has_names):
                    return oui_database

                for row in reader:
                    try:
                        if has_simple:
                            key_raw = row.get("OUI", "").strip().upper()
                            vendor = row.get("Vendor", "").strip()
                        else:
                            key_raw = row.get("MAC Prefix", "").strip().upper()
                            vendor = row.get("Vendor Name", "").strip()

                        # Clean Excel coercions or quoting if present
                        # Accept formats like 'AA:BB:CC', ="AA:BB:CC", 'AA:BB:CC
                        if key_raw.startswith("="):
                            key_raw = key_raw.lstrip("=")
                        if key_raw.startswith("'"):
                            key_raw = key_raw[1:]
                        if key_raw.startswith('"') and key_raw.endswith('"'):
                            key_raw = key_raw[1:-1]

                        if not key_raw or not vendor:
                            continue

                        # Normalize to AA:BB:CC
                        key = key_raw
                        key = key.replace('-', ':')
                        if ':' not in key and len(key) == 6:
                            key = ":".join([key[i:i+2] for i in range(0, 6, 2)])
                        elif ':' in key:
                            parts = key.split(':')
                            if len(parts) >= 3:
                                key = ':'.join(parts[:3])
                            else:
                                continue
                        else:
                            continue

                        oui_database[key] = vendor
                    except Exception:
                        continue
        except Exception as e:
            print(f"Warning: failed to load vendor CSV {newest_file}: {e}")
    else:
        print("Warning: no vendor CSV files found")

    if not oui_database:
        # small built-in fallback
        defaults = {
            "00:50:56": "VMware", "00:0C:29": "VMware", "00:1C:42": "Parallels",
            "08:00:27": "VirtualBox", "00:15:5D": "Microsoft", "00:16:3E": "Xen",
            "52:54:00": "QEMU", "00:1B:21": "Intel", "00:1F:5B": "Cisco",
        }
        oui_database.update(defaults)

    return oui_database


def get_vendor_from_mac(mac_address: str, oui_database: Dict[str, str]) -> str:
    return oui_database.get(get_mac_oui(mac_address), "Unknown")


# ----------------------------
# SNMP walk helpers
# ----------------------------
def snmp_walk(ip: str, community: str, base_oid: str, timeout: int, retries: int) -> List[Tuple[List[int], Any]]:
    """
    Walk OID and return list of (suffix_parts_as_ints, raw_value).
    suffix_parts are the numeric OID parts after base_oid.
    """
    results: List[Tuple[List[int], Any]] = []
    base_prefix = base_oid + "."

    for (errInd, errStat, errIdx, varBinds) in nextCmd(
        SnmpEngine(),
        CommunityData(community),
        UdpTransportTarget((ip, 161), timeout=timeout, retries=retries),
        ContextData(),
        ObjectType(ObjectIdentity(base_oid)),
        lexicographicMode=False,
    ):
        if errInd or errStat:
            break
        for oid, value in varBinds:
            oid_str = str(oid)
            if oid_str.startswith(base_prefix):
                suffix = oid_str[len(base_prefix):]
            elif oid_str == base_oid:
                suffix = ""
            else:
                # unexpected, but avoid crashing
                suffix = oid_str.split(".")[-1]
            suffix_parts = [int(p) for p in suffix.split(".") if p != ""]
            results.append((suffix_parts, value))
    return results


def walk_simple_index_map(ip: str, community: str, base_oid: str, timeout: int, retries: int) -> Dict[int, Any]:
    """
    Return {last_index_int: value} for tables whose index is a single integer.
    """
    out: Dict[int, Any] = {}
    for suffix, val in snmp_walk(ip, community, base_oid, timeout, retries):
        if not suffix:
            continue
        out[int(suffix[-1])] = val
    return out


# ----------------------------
# Interface naming/mapping
# ----------------------------
def get_if_names(ip, community, timeout, retries) -> Dict[int, str]:
    # ifName: 1.3.6.1.2.1.31.1.1.1.1.<ifIndex>
    raw = walk_simple_index_map(ip, community, "1.3.6.1.2.1.31.1.1.1.1", timeout, retries)
    return {int(k): str(v).replace("\x00", "").strip() for k, v in raw.items()}


def get_dot1d_baseport_to_ifindex(ip, community, timeout, retries) -> Dict[int, int]:
    # dot1dBasePortIfIndex: 1.3.6.1.2.1.17.1.4.1.2.<dot1dBasePort> = ifIndex
    raw = walk_simple_index_map(ip, community, "1.3.6.1.2.1.17.1.4.1.2", timeout, retries)
    m = {}
    for base_port, ifidx_val in raw.items():
        try:
            m[int(base_port)] = int(ifidx_val)
        except Exception:
            pass
    return m


# ----------------------------
# FDB discovery (Q-BRIDGE preferred)
# ----------------------------
def discover_mac_addresses(ip: str, community: str, timeout: int, retries: int) -> Dict[str, Dict[str, Any]]:
    """
    Return:
      {
        'AA:BB:CC:DD:EE:FF': {
           'port_name': '1/A11',
           'if_index': 25,
           'port_index': <dot1dBasePort>,
           'status': 3,
           'vlan': 192
        }, ...
      }
    """
    mac_map: Dict[str, Dict[str, Any]] = {}

    # map bridge port -> ifIndex and ifIndex -> ifName
    base_to_if = get_dot1d_baseport_to_ifindex(ip, community, timeout, retries)
    if_names = get_if_names(ip, community, timeout, retries)

    # Try Q-BRIDGE-MIB first: dot1qTpFdbPort/Status
    # dot1qTpFdbPort   1.3.6.1.2.1.17.7.1.2.2.1.2.<vlan>.<mac-6-bytes>
    # dot1qTpFdbStatus 1.3.6.1.2.1.17.7.1.2.2.1.3.<vlan>.<mac-6-bytes>
    q_port = snmp_walk(ip, community, "1.3.6.1.2.1.17.7.1.2.2.1.2", timeout, retries)
    q_stat = snmp_walk(ip, community, "1.3.6.1.2.1.17.7.1.2.2.1.3", timeout, retries)

    q_status_map: Dict[Tuple[int, str], int] = {}
    for suffix, val in q_stat:
        if len(suffix) >= 7:
            vlan = int(suffix[0])
            mac_bytes = bytes(suffix[1:7])
            mac = normalize_mac_bytes(mac_bytes)
            try:
                q_status_map[(vlan, mac)] = int(val)
            except Exception:
                pass

    found_q = 0
    for suffix, val in q_port:
        if len(suffix) < 7:
            continue
        vlan = int(suffix[0])
        mac_bytes = bytes(suffix[1:7])
        mac = normalize_mac_bytes(mac_bytes)
        try:
            bport = int(val)  # dot1dBasePort
        except Exception:
            continue

        status = q_status_map.get((vlan, mac), 0)
        if status != 3:  # learned
            continue

        if bport in base_to_if:
            ifindex = base_to_if[bport]
            pname = if_names.get(ifindex, str(ifindex))
            mac_map[mac] = {
                "port_name": pname,
                "if_index": ifindex,
                "port_index": bport,
                "status": status,
                "vlan": vlan,
            }
            found_q += 1

    if found_q:
        return mac_map

    # Fallback: BRIDGE-MIB (no VLAN dimension)
    # dot1dTpFdbAddress 1.3.6.1.2.1.17.4.3.1.1.<mac>
    # dot1dTpFdbPort    1.3.6.1.2.1.17.4.3.1.2.<mac> -> dot1dBasePort
    # dot1dTpFdbStatus  1.3.6.1.2.1.17.4.3.1.3.<mac>
    d_port = snmp_walk(ip, community, "1.3.6.1.2.1.17.4.3.1.2", timeout, retries)
    d_stat = snmp_walk(ip, community, "1.3.6.1.2.1.17.4.3.1.3", timeout, retries)

    d_status_map: Dict[str, int] = {}
    for suffix, val in d_stat:
        if len(suffix) >= 6:
            mac = normalize_mac_bytes(bytes(suffix[-6:]))
            try:
                d_status_map[mac] = int(val)
            except Exception:
                pass

    for suffix, val in d_port:
        if len(suffix) < 6:
            continue
        mac = normalize_mac_bytes(bytes(suffix[-6:]))
        status = d_status_map.get(mac, 0)
        if status != 3:
            continue
        try:
            bport = int(val)
        except Exception:
            continue
        if bport in base_to_if:
            ifindex = base_to_if[bport]
            pname = if_names.get(ifindex, str(ifindex))
            mac_map[mac] = {
                "port_name": pname,
                "if_index": ifindex,
                "port_index": bport,
                "status": status,
                "vlan": None,
            }

    return mac_map


# ----------------------------
# ARP (ipNetToPhysical -> ipNetToMedia fallback)
# ----------------------------
def get_arp_table(ip: str, community: str, timeout: int, retries: int) -> Dict[str, Dict[str, Any]]:
    """
    Return { 'AA:BB:CC:DD:EE:FF': {'ip_address': 'x.x.x.x', 'interface': <ifIndex>} }
    """
    arp: Dict[str, Dict[str, Any]] = {}

    # ipNetToPhysicalPhysAddress: 1.3.6.1.2.1.4.35.1.4.<ifIndex>.<addrType>.<addrLen>.<addrOctets...>
    phys = snmp_walk(ip, community, "1.3.6.1.2.1.4.35.1.4", timeout, retries)
    for suffix, val in phys:
        # Expected suffix like: [ifIndex, addrType(1=v4), addrLen(4), a,b,c,d]
        if len(suffix) < 7:
            continue
        ifindex = int(suffix[0])
        addr_type = int(suffix[1])
        addr_len = int(suffix[2])
        addr_octets = suffix[3:3+addr_len]
        if addr_type != 1 or addr_len != 4:
            continue
        ip_str = ".".join(str(x) for x in addr_octets)
        mac = format_mac_address(_to_octets(val))
        if mac == "FF:FF:FF:FF:FF:FF" or mac == "00:00:00:00:00:00":
            continue
        arp[mac] = {"ip_address": ip_str, "interface": ifindex}

    if arp:
        return arp

    # Fallback: ipNetToMediaPhysAddress 1.3.6.1.2.1.4.22.1.2.<ifIndex>.<ipv4>
    media = snmp_walk(ip, community, "1.3.6.1.2.1.4.22.1.2", timeout, retries)
    for suffix, val in media:
        # suffix like [ifIndex, a,b,c,d]
        if len(suffix) < 5:
            continue
        ifindex = int(suffix[0])
        ip_str = ".".join(str(x) for x in suffix[1:5])
        mac = format_mac_address(_to_octets(val))
        if mac == "FF:FF:FF:FF:FF:FF" or mac == "00:00:00:00:00:00":
            continue
        arp[mac] = {"ip_address": ip_str, "interface": ifindex}

    return arp


# ----------------------------
# LLDP / CDP neighbors → by ifIndex
# ----------------------------
def discover_lldp_info(ip: str, community: str, timeout: int, retries: int) -> Dict[str, Any]:
    """
    Returns:
      {
        'by_ifindex': { ifIndex: {'sys_name': ..., 'port_id': ...} },
        'raw': { 'sys_name': {...}, 'port_id': {...}, 'sys_desc': {...} }
      }

    We map using lldpRemSysName indices: <timeMark>.<localPortNum>.<remIndex>
    localPortNum is commonly the ifIndex on many vendors (including HPE/Aruba & Cisco).
    """
    by_if: Dict[int, Dict[str, str]] = {}

    # sysName / portId / sysDesc
    sys_name = snmp_walk(ip, community, "1.0.8802.1.1.2.1.4.1.1.9", timeout, retries)
    port_id  = snmp_walk(ip, community, "1.0.8802.1.1.2.1.4.1.1.7", timeout, retries)
    sys_desc = snmp_walk(ip, community, "1.0.8802.1.1.2.1.4.1.1.10", timeout, retries)

    # Build quick maps keyed by (localPortNum, remIndex)
    name_map: Dict[Tuple[int, int], str] = {}
    for suffix, val in sys_name:
        if len(suffix) >= 3:
            lport = int(suffix[1])
            rindex = int(suffix[2])
            name_map[(lport, rindex)] = str(val)

    portid_map: Dict[Tuple[int, int], str] = {}
    for suffix, val in port_id:
        if len(suffix) >= 3:
            lport = int(suffix[1])
            rindex = int(suffix[2])
            portid_map[(lport, rindex)] = str(val)

    # Combine into by_if
    all_keys = set(name_map.keys()) | set(portid_map.keys())
    for (lport, rindex) in all_keys:
        by_if.setdefault(lport, {})
        if (lport, rindex) in name_map:
            by_if[lport]["sys_name"] = name_map[(lport, rindex)]
        if (lport, rindex) in portid_map:
            by_if[lport]["port_id"] = portid_map[(lport, rindex)]

    # also expose raw for debugging
    raw = {
        "sys_name": { ".".join(map(str, s)): str(v) for s, v in sys_name },
        "port_id":  { ".".join(map(str, s)): str(v) for s, v in port_id },
        "sys_desc": { ".".join(map(str, s)): str(v) for s, v in sys_desc },
    }

    return {"by_ifindex": by_if, "raw": raw}


def discover_cdp_info(ip: str, community: str, timeout: int, retries: int) -> Dict[str, Any]:
    """
    Returns:
      {
        'by_ifindex': { ifIndex: {'device_id': ..., 'platform': ...} },
        'raw': {...}
      }

    cdpCacheDeviceId .1.3.6.1.4.1.9.9.23.1.2.1.1.6.<ifIndex>.<cacheDeviceIndex>
    cdpCachePlatform .1.3.6.1.4.1.9.9.23.1.2.1.1.8.<ifIndex>.<cacheDeviceIndex>
    """
    by_if: Dict[int, Dict[str, str]] = {}

    dev_id = snmp_walk(ip, community, "1.3.6.1.4.1.9.9.23.1.2.1.1.6", timeout, retries)
    plat   = snmp_walk(ip, community, "1.3.6.1.4.1.9.9.23.1.2.1.1.8", timeout, retries)

    for suffix, val in dev_id:
        if len(suffix) >= 2:
            ifidx = int(suffix[0])
            by_if.setdefault(ifidx, {})
            by_if[ifidx]["device_id"] = str(val)

    for suffix, val in plat:
        if len(suffix) >= 2:
            ifidx = int(suffix[0])
            by_if.setdefault(ifidx, {})
            by_if[ifidx]["platform"] = str(val)

    raw = {
        "device_id": { ".".join(map(str, s)): str(v) for s, v in dev_id },
        "platform":  { ".".join(map(str, s)): str(v) for s, v in plat  },
    }
    return {"by_ifindex": by_if, "raw": raw}


# ----------------------------
# Hostname from device
# ----------------------------
def get_device_hostname(ip_address: str, snmp_community: str = "public", snmp_timeout: int = 2, snmp_retries: int = 1):
    """
    Try SNMP sysName (1.3.6.1.2.1.1.5.0), then reverse DNS.
    """
    # SNMP sysName
    try:
        for (errInd, errStat, errIdx, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(snmp_community),
            UdpTransportTarget((ip_address, 161), timeout=snmp_timeout, retries=snmp_retries),
            ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.1.5.0")),
        ):
            if errInd or errStat:
                break
            for _oid, value in varBinds:
                name = str(value).strip()
                if name:
                    return name
    except Exception:
        pass

    # Reverse DNS
    try:
        h, _a, _b = socket.gethostbyaddr(ip_address)
        return h
    except Exception:
        return None


# ----------------------------
# quick self-test
# ----------------------------
def test_mac_discovery(switch_ip, snmp_community="public", snmp_timeout=2, snmp_retries=1):
    print(f"\n=== Testing MAC Discovery on {switch_ip} ===")

    oui_db = load_mac_oui_database()
    mac_data = discover_mac_addresses(switch_ip, snmp_community, snmp_timeout, snmp_retries)
    arp_table = get_arp_table(switch_ip, snmp_community, snmp_timeout, snmp_retries)

    print(f"MACs found: {len(mac_data)}  |  ARP entries: {len(arp_table)}")

    for i, (mac, info) in enumerate(list(mac_data.items())[:10], 1):
        vendor = get_vendor_from_mac(mac, oui_db)
        ip_info = arp_table.get(mac, {})
        print(f"{i:>2}. {mac}  ->  {info['port_name']}  ifIndex={info['if_index']}  "
              f"VLAN={info.get('vlan')}  Vendor={vendor}  IP={ip_info.get('ip_address', 'Unknown')}")

    lldp = discover_lldp_info(switch_ip, snmp_community, snmp_timeout, snmp_retries)
    cdp  = discover_cdp_info(switch_ip, snmp_community, snmp_timeout, snmp_retries)
    if lldp["by_ifindex"]:
        print("\nLLDP neighbors by ifIndex (first 5):")
        for ifi, dat in list(lldp["by_ifindex"].items())[:5]:
            print(f"  ifIndex {ifi}: {dat}")
    if cdp["by_ifindex"]:
        print("\nCDP neighbors by ifIndex (first 5):")
        for ifi, dat in list(cdp["by_ifindex"].items())[:5]:
            print(f"  ifIndex {ifi}: {dat}")


if __name__ == "__main__":
    # Example manual test (edit to your targets/community as needed)
    tests = ["192.0.2.113"]
    for t in tests:
        try:
            test_mac_discovery(t)
            print("=" * 60)
        except Exception as e:
            print(f"Error testing {t}: {e}")
            print("=" * 60)
