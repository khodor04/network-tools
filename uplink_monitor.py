#!/usr/bin/env python3
"""
LLDP Uplink Monitor (simple)
- Reads latest CSV from results/Switch IP Scanner/
- For each live switch, fetches LLDP neighbors and resolves local ifIndex -> port name (e.g., 1/A11)
- Writes consolidated CSV into results/Uplink Monitor/
"""

import os
import sys
import csv
import re
from datetime import datetime
from pysnmp.hlapi import *

# ---- OIDs ----
OID_LLDP_SYSNAME   = "1.0.8802.1.1.2.1.4.1.1.9"  # lldpRemSysName
OID_LLDP_PORTDESC  = "1.0.8802.1.1.2.1.4.1.1.8"  # lldpRemPortDesc
OID_IFNAME         = "1.3.6.1.2.1.31.1.1.1.1"    # ifName.<ifIndex>
OID_IFDESCR        = "1.3.6.1.2.1.2.2.1.2"       # ifDescr.<ifIndex> (fallback)

# ---- Settings (adjust if needed) ----
DEFAULT_COMMUNITY = "public"
DEFAULT_TIMEOUT   = 5
DEFAULT_RETRIES   = 1

# Column names we expect from Switch IP Scanner
SCANNER_IP_COL   = "IP Address"
SCANNER_NAME_COL = "Hostname"
SCANNER_STATUS   = "Status"   # we only include "Live"

def base_dirs():
    """Return (base_dir, results_dir) using the script location."""
    if getattr(sys, 'frozen', False):
        base_dir = os.path.dirname(sys.executable)
    else:
        base_dir = os.path.dirname(os.path.abspath(__file__))
    results_dir = os.path.join(base_dir, "results")
    return base_dir, results_dir

def find_latest_scanner_csv(results_dir):
    scan_dir = os.path.join(results_dir, "Switch IP Scanner")
    if not os.path.isdir(scan_dir):
        raise FileNotFoundError(f"Switch IP Scanner folder not found: {scan_dir}")
    csvs = [f for f in os.listdir(scan_dir) if f.lower().endswith(".csv")]
    if not csvs:
        raise FileNotFoundError(f"No CSV files in {scan_dir}")
    csvs_sorted = sorted(csvs, key=lambda f: os.path.getmtime(os.path.join(scan_dir, f)), reverse=True)
    return os.path.join(scan_dir, csvs_sorted[0])

def load_switch_inventory(csv_path):
    """
    Returns:
      switches: list of {'ip':..., 'name':...} filtered to Status == Live (if Status column exists)
      ip_to_name: {ip: hostname}
      name_to_ip: {hostname_lower: ip}
    """
    switches = []
    ip_to_name = {}
    name_to_ip = {}

    with open(csv_path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        # Tolerate alternative headers (fallbacks)
        headers = {h.lower(): h for h in reader.fieldnames or []}
        ip_col   = headers.get(SCANNER_IP_COL.lower()) or headers.get("switch ip") or headers.get("ip")
        name_col = headers.get(SCANNER_NAME_COL.lower()) or headers.get("switch name") or headers.get("hostname")
        status_c = headers.get(SCANNER_STATUS.lower()) or headers.get("state") or headers.get("status")

        if not ip_col or not name_col:
            raise ValueError(f"Could not find IP/Hostname columns in {csv_path}. Found headers: {reader.fieldnames}")

        for row in reader:
            ip   = (row.get(ip_col) or "").strip()
            name = (row.get(name_col) or "").strip()
            status = (row.get(status_c) or "Live").strip() if status_c else "Live"
            if not ip or not name:
                continue
            if status.lower() != "live":
                continue
            switches.append({"ip": ip, "name": name})
            ip_to_name[ip] = name
            name_to_ip[name.lower()] = ip

    return switches, ip_to_name, name_to_ip

def snmp_walk(ip, community, oid, timeout=DEFAULT_TIMEOUT, retries=DEFAULT_RETRIES):
    iterator = nextCmd(
        SnmpEngine(),
        CommunityData(community),
        UdpTransportTarget((ip, 161), timeout=timeout, retries=retries),
        ContextData(),
        ObjectType(ObjectIdentity(oid)),
        lexicographicMode=False
    )
    for errInd, errStat, errIdx, varBinds in iterator:
        if errInd:
            raise RuntimeError(f"SNMP error on {ip} for {oid}: {errInd}")
        if errStat:
            raise RuntimeError(f"SNMP status on {ip} for {oid}: {errStat.prettyPrint()}")
        for oid_obj, val in varBinds:
            yield str(oid_obj), str(val)

def get_ifindex_to_name(ip, community):
    """Build {ifIndex:int -> ifName/ifDescr:str}"""
    mapping = {}
    # Try ifName
    try:
        for oid, val in snmp_walk(ip, community, OID_IFNAME):
            parts = oid.split(".")
            if not parts: 
                continue
            try:
                ifindex = int(parts[-1])
                name = (val or "").strip().strip('"').strip("'")
                if name:
                    mapping[ifindex] = name
            except ValueError:
                pass
    except Exception:
        # ignore; will try ifDescr fallback
        pass

    # Fallback ifDescr where missing
    try:
        for oid, val in snmp_walk(ip, community, OID_IFDESCR):
            parts = oid.split(".")
            if not parts:
                continue
            try:
                ifindex = int(parts[-1])
                if ifindex not in mapping or not mapping[ifindex]:
                    name = (val or "").strip().strip('"').strip("'")
                    if name:
                        mapping[ifindex] = name
            except ValueError:
                pass
    except Exception:
        pass

    return mapping

def lldp_local_to_remote_with_names(ip, community="public"):
    """
    Returns list of rows:
      {'localIndex': int, 'localIf': '1/A11', 'remoteSys': 'IDF-G-4', 'remotePort': '1/A11'}
    """
    ifmap = get_ifindex_to_name(ip, community)

    # Step 1: lldpRemSysName
    sysname_rows = {}  # key=(localPortNum, remIndex)
    for oid, val in snmp_walk(ip, community, OID_LLDP_SYSNAME):
        parts = oid.split(".")
        if len(parts) < 3:
            continue
        try:
            remIndex = int(parts[-1])
            localPort = int(parts[-2])   # ifIndex
        except ValueError:
            continue
        sysname_rows[(localPort, remIndex)] = (val or "").strip().strip('"').strip("'")

    # Step 2: lldpRemPortDesc
    rows = []
    for oid, val in snmp_walk(ip, community, OID_LLDP_PORTDESC):
        parts = oid.split(".")
        if len(parts) < 3:
            continue
        try:
            remIndex = int(parts[-1])
            localPort = int(parts[-2])  # ifIndex again
        except ValueError:
            continue

        remote_portdesc = (val or "").strip().strip('"').strip("'")
        remote_sysname  = sysname_rows.get((localPort, remIndex), "")
        local_ifname    = ifmap.get(localPort, f"if{localPort}")

        # Add ' prefix to port names to prevent Excel date interpretation
        if local_ifname and not local_ifname.startswith("'"):
            local_ifname = "'" + local_ifname
        if remote_portdesc and not remote_portdesc.startswith("'"):
            remote_portdesc = "'" + remote_portdesc

        rows.append({
            "localIndex": localPort,
            "localIf": local_ifname,
            "remoteSys": remote_sysname,
            "remotePort": remote_portdesc
        })

    rows.sort(key=lambda r: r["localIndex"])
    return rows

def ensure_dir(path):
    os.makedirs(path, exist_ok=True)

def save_results_csv(results_rows, out_dir):
    ensure_dir(out_dir)
    ts = datetime.now().strftime("%d-%m-%y_%H-%M-%S")
    out_path = os.path.join(out_dir, f"uplink_monitor-{ts}.csv")

    fields = [
        "Switch IP", "Switch Name", "Switch Port",
        "Neighbor Switch Name", "Neighbor Switch Port",
        "Neighbor Switch IP", "Protocol"
    ]
    with open(out_path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(results_rows)

    return out_path

def main():
    # Resolve paths
    _, results_dir = base_dirs()
    uplink_dir   = os.path.join(results_dir, "Uplink Monitor")

    # Find latest Switch IP Scanner CSV
    scanner_csv = find_latest_scanner_csv(results_dir)
    print(f"[INFO] Loading inventory: {scanner_csv}")

    switches, ip_to_name, name_to_ip = load_switch_inventory(scanner_csv)
    if not switches:
        print("[WARN] No switches found (Status != Live?).")
        sys.exit(0)

    # SNMP settings (simple: just use defaults here; edit if needed)
    community = DEFAULT_COMMUNITY

    all_out_rows = []
    total = len(switches)

    for i, sw in enumerate(switches, 1):
        sip = sw["ip"]; sname = sw["name"]
        print(f"[{i}/{total}] {sip} ({sname}) ...")

        try:
            rows = lldp_local_to_remote_with_names(sip, community)
        except Exception as e:
            print(f"  [ERROR] SNMP/LLDP failed on {sip}: {e}")
            all_out_rows.append({
                "Switch IP": sip,
                "Switch Name": sname,
                "Switch Port": "ERROR",
                "Neighbor Switch Name": str(e),
                "Neighbor Switch Port": "",
                "Neighbor Switch IP": "",
                "Protocol": "LLDP"
            })
            continue

        if not rows:
            all_out_rows.append({
                "Switch IP": sip,
                "Switch Name": sname,
                "Switch Port": "NONE",
                "Neighbor Switch Name": "NONE",
                "Neighbor Switch Port": "NONE",
                "Neighbor Switch IP": "",
                "Protocol": "LLDP"
            })
            continue

        # Convert per-neighbor rows to CSV schema
        for r in rows:
            remote_name = r["remoteSys"] or ""
            remote_port = r["remotePort"] or ""
            # Best-effort neighbor IP via inventory reverse map
            neighbor_ip = name_to_ip.get(remote_name.lower(), "")

            all_out_rows.append({
                "Switch IP": sip,
                "Switch Name": sname,
                "Switch Port": r["localIf"],
                "Neighbor Switch Name": remote_name,
                "Neighbor Switch Port": remote_port,
                "Neighbor Switch IP": neighbor_ip,
                "Protocol": "LLDP"
            })

    out_path = save_results_csv(all_out_rows, uplink_dir)
    print(f"\n[OK] Saved {len(all_out_rows)} rows to:\n{out_path}")

if __name__ == "__main__":
    main()
