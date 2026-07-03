import os
import sys
import csv
import time
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from configparser import ConfigParser

try:
    from mac_discovery import get_arp_table, get_device_hostname, load_mac_oui_database, get_vendor_from_mac
    MAC_DISCOVERY_AVAILABLE = True
except Exception:
    MAC_DISCOVERY_AVAILABLE = False


def load_config():
    # Locate config.ini next to the executable when frozen, else next to script
    if getattr(sys, 'frozen', False):
        base_dir = os.path.dirname(sys.executable)
    else:
        base_dir = os.path.dirname(__file__)
    config_path = os.path.join(base_dir, 'config.ini')
    if not os.path.exists(config_path):
        # Fallback: parent directory (useful during dev or if config copied differently)
        alt = os.path.join(os.path.dirname(base_dir), 'config.ini')
        if os.path.exists(alt):
            config_path = alt
    parser = ConfigParser()
    parser.read(config_path, encoding='utf-8')
    return parser


def normalize_ranges(range_text: str):
    ranges = []
    if not range_text:
        return ranges
    for part in [p.strip() for p in range_text.split(',') if p.strip()]:
        try:
            if '/' in part:
                net = ipaddress.ip_network(part, strict=False)
                ranges.append((int(net.network_address), int(net.broadcast_address)))
            elif '-' in part:
                left, right = [t.strip() for t in part.split('-', 1)]
                start = int(ipaddress.ip_address(left))
                end = int(ipaddress.ip_address(right))
                if start > end:
                    start, end = end, start
                ranges.append((start, end))
            else:
                ipi = int(ipaddress.ip_address(part))
                ranges.append((ipi, ipi))
        except Exception:
            continue
    return ranges


def iter_ips(ranges):
    for start, end in ranges:
        for ipi in range(start, end + 1):
            yield ipaddress.ip_address(ipi)


def ping_ip(ip: str, timeout: int):
    # Windows ping: -n 1 -w timeout(ms)
    import subprocess
    try:
        result = subprocess.run(['ping', '-n', '1', '-w', str(timeout * 1000), ip],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return result.returncode == 0
    except Exception:
        return False


def resolve_mac_from_arp(arp_table: dict, ip: str):
    # mac_discovery.get_arp_table returns mapping by MAC -> info{ip_address,...}
    # Build inverse: IP -> MAC
    by_ip = {}
    for mac, info in (arp_table or {}).items():
        ipaddr = info.get('ip_address')
        if ipaddr:
            by_ip[ipaddr] = mac
    return by_ip.get(ip)


def normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    # Remove non-hex and build colon-separated uppercase
    import re
    hex_only = ''.join(re.findall(r'[0-9A-Fa-f]', mac))
    if len(hex_only) < 12:
        return None
    hex_only = hex_only[:12].upper()
    pairs = [hex_only[i:i+2] for i in range(0, 12, 2)]
    return ':'.join(pairs)

def get_mac_oui(mac: str | None) -> str | None:
    """Extract first 3 octets for OUI lookup"""
    if not mac:
        return None
    import re
    hex_only = ''.join(re.findall(r'[0-9A-Fa-f]', mac))
    if len(hex_only) < 6:
        return None
    hex_only = hex_only[:6].upper()  # First 3 octets only
    pairs = [hex_only[i:i+2] for i in range(0, 6, 2)]
    return ':'.join(pairs)

def get_vendor_from_mac(mac: str, oui_db: dict) -> str:
    """Get vendor from MAC address using OUI database"""
    if not mac or not oui_db:
        return "Unknown"
    oui = get_mac_oui(mac)
    if oui:
        return oui_db.get(oui, "Unknown")
    return "Unknown"


def build_output_folder():
    if getattr(sys, 'frozen', False):
        base_dir = os.path.dirname(sys.executable)
        results_base = os.path.join(base_dir, 'results')
    else:
        base_dir = os.path.dirname(__file__)
        results_base = os.path.join(base_dir, 'dist', 'results')
    out_dir = os.path.join(results_base, 'IP Scanner')
    os.makedirs(out_dir, exist_ok=True)
    return out_dir


def main():
    print('=== IP Scanner Tool ===')
    print()

    config = load_config()

    # Settings
    ip_ranges_text = config.get('IP_SCANNER', 'ip_ranges', fallback='')
    ping_timeout = config.getint('IP_SCANNER', 'ping_timeout', fallback=1)
    max_workers = config.getint('IP_SCANNER', 'max_workers', fallback=50)
    core_switch_ip = config.get('IP_SCANNER', 'core_switch_ip', fallback=None)
    snmp_community = config.get('IP_SCANNER', 'snmp_community', fallback='public')
    snmp_timeout = config.getint('SWITCH_IP_SCANNER', 'snmp_timeout', fallback=2)
    snmp_retries = config.getint('SWITCH_IP_SCANNER', 'snmp_retries', fallback=1)

    ranges = normalize_ranges(ip_ranges_text)
    if not ranges:
        print('No IP ranges configured in [IP_SCANNER] ip_ranges')
        input('Press any key to exit...')
        return

    out_dir = build_output_folder()
    timestamp = time.strftime('%d-%m-%y_%H-%M-%S')
    csv_path = os.path.join(out_dir, f'IP Scanner-{timestamp}.csv')

    # Build ARP (from core) and OUI DB
    if MAC_DISCOVERY_AVAILABLE and core_switch_ip:
        print(f'Getting ARP from core {core_switch_ip}...')
        arp_table = get_arp_table(core_switch_ip, snmp_community, snmp_timeout, snmp_retries)
        print(f'Core ARP entries: {len(arp_table)}')
        oui_db = load_mac_oui_database()
    else:
        arp_table = {}
        oui_db = {}

    # Scan
    ips = list(str(ip) for ip in iter_ips(ranges))
    print(f'Total IPs to scan: {len(ips)}')

    results = []

    def scan_one(ip):
        live = ping_ip(ip, ping_timeout)
        status = 'Live' if live else 'Dead'
        mac = None
        vendor = None
        hostname = None
        if MAC_DISCOVERY_AVAILABLE and arp_table:
            mac = normalize_mac(resolve_mac_from_arp(arp_table, ip))
            if mac:
                vendor = get_vendor_from_mac(mac, oui_db)
        if live:
            try:
                hostname = get_device_hostname(ip, snmp_community, snmp_timeout, snmp_retries)
            except Exception:
                hostname = None
        return {
            'IP Address': ip,
            'Status': status,
            'MAC Address': mac or '',
            'Vendor': vendor or '',
            'Hostname': hostname or ''
        }

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {executor.submit(scan_one, ip): ip for ip in ips}
        for i, fut in enumerate(as_completed(future_map), 1):
            res = fut.result()
            if i % 50 == 0:
                print(f'  Scanned {i}/{len(ips)}')
            results.append(res)

    # Write CSV
    fieldnames = ['IP Address', 'Status', 'MAC Address', 'Vendor', 'Hostname']
    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, quoting=csv.QUOTE_ALL)
        writer.writeheader()
        for row in results:
            # Write MAC as-is (no Excel coercion) per requirement
            writer.writerow(row)

    print()
    print('Scan complete!')
    print(f'CSV exported to: {csv_path}')
    input('Press any key to continue...')


if __name__ == '__main__':
    main()


