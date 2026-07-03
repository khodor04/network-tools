#!/usr/bin/env python3
"""
Vendors Names Tool
Build a MAC OUI (MAC Prefix -> Vendor Name) CSV in the format:
  MAC Prefix,Vendor Name

Sources (prefer official IEEE registries):
 - IEEE MA-L (OUI, 24-bit): https://standards-oui.ieee.org/oui/oui.csv
 - IEEE MA-M (28-bit):      https://standards-oui.ieee.org/mam/mam.csv
 - IEEE MA-S (36-bit):      https://standards-oui.ieee.org/oui36/oui36.csv

If online fetch fails, falls back to any existing CSVs found under results/Vendors Names(/csv).
"""

import requests
import csv
import configparser
import os
from datetime import datetime
import sys
import re

def load_config():
    """Load configuration from config.ini"""
    config = configparser.ConfigParser()
    
    # Try to find config.ini in the same directory as the executable
    if getattr(sys, 'frozen', False):
        # Running as compiled executable
        config_path = os.path.join(os.path.dirname(sys.executable), 'config.ini')
    else:
        # Running as script
        config_path = os.path.join(os.path.dirname(__file__), 'config.ini')
    
    if not os.path.exists(config_path):
        print(f"Error: Config file not found at {config_path}")
        print("Please ensure config.ini is in the same directory as the executable.")
        sys.exit(1)
    
    config.read(config_path)
    return config

def _http_get(url, timeout=30):
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'
    }
    resp = requests.get(url, timeout=timeout, headers=headers)
    resp.raise_for_status()
    return resp.text

def _dash_to_colon(prefix: str) -> str:
    # 00-04-63 -> 00:04:63 ; take first 3 bytes
    prefix = prefix.strip().upper()
    prefix = prefix.replace('-', ':')
    if ':' in prefix:
        parts = [p[:2] for p in prefix.split(':')]
        if len(parts) >= 3:
            return ':'.join(parts[:3])
    # Raw hex fallback
    h = re.sub(r'[^0-9A-F]', '', prefix)[:6]
    if len(h) == 6:
        return ':'.join([h[i:i+2] for i in range(0, 6, 2)])
    return ''


def _parse_wireshark_manuf(content: str):
    """Parse Wireshark manuf format and return list of {MAC Prefix, Vendor Name}"""
    results = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split('\t')
        if len(parts) >= 2:
            mac_prefix = _dash_to_colon(parts[0])
            vendor = parts[1].strip()
            if mac_prefix and vendor:
                results.append({'MAC Prefix': mac_prefix, 'Vendor Name': vendor})
    return results


def extract_mac_vendors_from_ieee(oui_text: str, mam_text: str | None = None, oui36_text: str | None = None):
    """Parse IEEE CSV texts and return list of dicts: {'MAC Prefix','Vendor Name'}"""
    results = {}

    def parse_one(text: str, assignment_col: str = 'Assignment', org_col: str = 'Organization Name'):
        reader = csv.DictReader(text.splitlines())
        # try to detect headers case-insensitively
        headers = [h.strip() for h in (reader.fieldnames or [])]
        # map columns
        def pick(name):
            for h in headers:
                if h.lower() == name.lower():
                    return h
            return name
        a_col = pick(assignment_col)
        v_col = pick(org_col)
        for row in reader:
            raw = (row.get(a_col) or '').strip()
            ven = (row.get(v_col) or '').strip()
            if not raw or not ven:
                continue
            mac_prefix = _dash_to_colon(raw)
            if mac_prefix:
                results[mac_prefix] = ven

    if oui_text:
        parse_one(oui_text)
    if mam_text:
        parse_one(mam_text)
    if oui36_text:
        parse_one(oui36_text)

    out = [{'MAC Prefix': k, 'Vendor Name': v} for k, v in results.items()]
    print(f"Parsed {len(out)} prefixes from IEEE CSVs")
    return out


def _load_existing_vendor_csvs(base_dir: str):
    """Merge any existing CSVs under results/Vendors Names(/csv) into list of {MAC Prefix,Vendor Name}."""
    results = {}
    vendor_dirs = [
        os.path.join(base_dir, 'results', 'Vendors Names'),
        os.path.join(base_dir, 'results', 'Vendors Names', 'csv'),
        os.path.join(base_dir, 'dist', 'results', 'Vendors Names'),
        os.path.join(base_dir, 'dist', 'results', 'Vendors Names', 'csv'),
        os.path.join(os.path.dirname(base_dir), 'results', 'Vendors Names'),
        os.path.join(os.path.dirname(base_dir), 'results', 'Vendors Names', 'csv'),
    ]
    for d in vendor_dirs:
        if not os.path.isdir(d):
            continue
        for fn in os.listdir(d):
            if not fn.lower().endswith('.csv'):
                continue
            path = os.path.join(d, fn)
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    reader = csv.DictReader(f)
                    headers = [h.strip() for h in (reader.fieldnames or [])]
                    has_simple = ('OUI' in headers and 'Vendor' in headers)
                    has_names = ('MAC Prefix' in headers and 'Vendor Name' in headers)
                    if not (has_simple or has_names):
                        continue
                    for row in reader:
                        if has_simple:
                            key = (row.get('OUI') or '').strip().upper()
                            ven = (row.get('Vendor') or '').strip()
                        else:
                            key = (row.get('MAC Prefix') or '').strip().upper()
                            ven = (row.get('Vendor Name') or '').strip()
                        if not key or not ven:
                            continue
                        # clean leading = or quotes
                        if key.startswith('='):
                            key = key.lstrip('=')
                        if key.startswith("'"):
                            key = key[1:]
                        key = key.replace('-', ':')
                        parts = key.split(':')
                        if len(parts) >= 3:
                            key = ':'.join(p[:2] for p in parts[:3])
                        else:
                            h = re.sub(r'[^0-9A-F]', '', key)[:6]
                            if len(h) == 6:
                                key = ':'.join([h[i:i+2] for i in range(0, 6, 2)])
                            else:
                                continue
                        results[key] = ven
            except Exception:
                continue
    return [{'MAC Prefix': k, 'Vendor Name': v} for k, v in results.items()]

def save_to_csv(mac_vendors, output_path):
    """Save MAC address and vendor data to CSV file"""
    if not mac_vendors:
        print("No MAC address prefixes found to save")
        return
    
    try:
        print(f"Saving {len(mac_vendors)} MAC address prefixes to CSV file...")
        with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['MAC Prefix', 'Vendor Name']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames, quoting=csv.QUOTE_ALL)
            
            writer.writeheader()
            for mac_vendor in mac_vendors:
                # Ensure MAC Prefix renders as text in Excel
                prefix = mac_vendor.get('MAC Prefix', '')
                # Do NOT change the stored value; only coerce on write for Excel safety
                safe_prefix = f"'{prefix}" if prefix else ''
                writer.writerow({'MAC Prefix': safe_prefix, 'Vendor Name': mac_vendor.get('Vendor Name', '')})
        
        print(f"Successfully saved {len(mac_vendors)} MAC address prefixes to {output_path}")
    except Exception as e:
        print(f"Error saving CSV file: {e}")
        sys.exit(1)

def main():
    """Main function"""
    print("=== Vendors Names Tool ===")
    print("Extracting MAC address prefixes and vendor names from IANA Enterprise Numbers")
    print()
    
    # Load configuration
    config = load_config()
    
    # Get settings from config
    output_prefix = config.get('VENDORS_NAMES', 'output_filename_prefix')
    timestamp_format = config.get('OUTPUT_FORMATS', 'timestamp_format')
    
    # Create output folder structure
    base_output_folder = config.get('GENERAL', 'output_folder', fallback='results')
    vendors_names_folder = os.path.join(base_output_folder, 'Vendors Names')
    
    if not os.path.exists(vendors_names_folder):
        print(f"Creating output directory: {vendors_names_folder}")
        os.makedirs(vendors_names_folder)
    
    # Generate timestamp
    timestamp = datetime.now().strftime(timestamp_format)
    output_filename = f"{output_prefix}-{timestamp}.csv"
    output_path = os.path.join(vendors_names_folder, output_filename)
    
    print(f"Output file: {output_path}")
    print()
    
    # Try multiple IEEE OUI sources
    sources = [
        ('https://standards-oui.ieee.org/oui/oui.csv', 'MA-L'),
        ('https://standards-oui.ieee.org/mam/mam.csv', 'MA-M'),
        ('https://standards-oui.ieee.org/oui36/oui36.csv', 'MA-S'),
        ('https://raw.githubusercontent.com/wireshark/wireshark/master/manuf', 'Wireshark'),
        ('https://gitlab.com/wireshark/wireshark/-/raw/master/manuf', 'Wireshark Alt'),
    ]
    
    mac_vendors = []
    for url, name in sources:
        try:
            print(f"Trying {name} source: {url}")
            content = _http_get(url, timeout=30)
            if 'manuf' in url:
                # Parse Wireshark manuf format
                mac_vendors.extend(_parse_wireshark_manuf(content))
            else:
                # Parse IEEE CSV format
                if 'oui.csv' in url:
                    mac_vendors.extend(extract_mac_vendors_from_ieee(content, None, None))
                elif 'mam.csv' in url:
                    mac_vendors.extend(extract_mac_vendors_from_ieee(None, content, None))
                elif 'oui36.csv' in url:
                    mac_vendors.extend(extract_mac_vendors_from_ieee(None, None, content))
            if mac_vendors:
                print(f"Successfully loaded {len(mac_vendors)} entries from {name}")
                break
        except Exception as e:
            print(f"Failed to load from {name}: {e}")
            continue
    
    if not mac_vendors:
        print("All online sources failed, trying existing local CSVs...")
        try:
            base_dir = os.path.dirname(__file__) if not getattr(sys, 'frozen', False) else os.path.dirname(sys.executable)
            mac_vendors = _load_existing_vendor_csvs(base_dir)
        except Exception as e:
            print(f"Failed to load local CSVs: {e}")
            mac_vendors = []
    print()
    
    if not mac_vendors:
        print("No MAC address prefixes found in the downloaded content")
        input("Press any key to continue...")
        sys.exit(1)
    
    # Save to CSV
    save_to_csv(mac_vendors, output_path)
    print()
    
    print("=" * 60)
    print("PROCESS COMPLETED SUCCESSFULLY!")
    print(f"Found {len(mac_vendors)} MAC address prefixes")
    print(f"Results saved to: {output_path}")
    print("=" * 60)
    print()
    input("Press any key to continue...")

if __name__ == "__main__":
    main()
