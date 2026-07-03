#!/usr/bin/env python3
"""
Vendor OID Catalog Tool
Downloads and parses the IANA Enterprise Numbers registry to create a CSV catalog
of PEN (Private Enterprise Numbers) and vendor names.
"""

import requests
import re
import csv
import configparser
import os
from datetime import datetime
import sys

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

def download_enterprise_numbers(url):
    """Download the enterprise numbers file from IANA"""
    try:
        print(f"Downloading enterprise numbers from: {url}")
        print("Please wait...")
        response = requests.get(url, timeout=30)
        response.raise_for_status()
        print("Download completed successfully!")
        return response.text
    except requests.RequestException as e:
        print(f"Error downloading file: {e}")
        sys.exit(1)

def parse_enterprise_numbers(content):
    """Parse the enterprise numbers content and extract PEN and vendor names"""
    vendors = []
    
    print("Parsing enterprise numbers data...")
    
    # Split content into lines
    lines = content.split('\n')
    total_lines = len(lines)
    
    i = 0
    processed = 0
    while i < len(lines):
        line = lines[i].strip()
        
        # Show progress every 1000 lines
        if processed % 1000 == 0 and processed > 0:
            print(f"Processed {processed}/{total_lines} lines...")
        
        # Skip empty lines and comments
        if not line or line.startswith('#') or line.startswith('(') or line.startswith('Prefix:') or line.startswith('This file is') or line.startswith('Decimal') or line.startswith('SMI Network Management'):
            i += 1
            processed += 1
            continue
        
        # Look for PEN number (starts with digits only, no spaces)
        if re.match(r'^\d+$', line):
            pen = line
            vendor_name = None
            
            # Look for organization name in next few lines
            j = i + 1
            while j < len(lines) and j < i + 10:  # Look ahead max 10 lines
                next_line = lines[j].strip()
                
                # Skip empty lines
                if not next_line:
                    j += 1
                    continue
                
                # If we hit another PEN number, stop looking
                if re.match(r'^\d+$', next_line):
                    break
                
                # Check if this line looks like an organization name
                # Organization names are at the beginning of the line and don't contain @ or special patterns
                if ('@' not in next_line and  # Not an email
                    len(next_line) > 2 and  # Not too short
                    not next_line.startswith('(') and  # Not a comment
                    not next_line.startswith('http') and  # Not a URL
                    not next_line.startswith('www.') and  # Not a URL
                    not next_line.startswith('iana&') and  # Not an email pattern
                    not re.match(r'^[a-z]+\.[a-z]+$', next_line)):  # Not a simple domain
                    
                    vendor_name = next_line
                    break
                
                j += 1
            
            # Only add if we found a valid vendor name
            if vendor_name and len(vendor_name) > 2:
                # Strip leading spaces from vendor name
                vendor_name = vendor_name.strip()
                vendors.append({
                    'PEN': pen,
                    'Vendor Name': vendor_name
                })
        
        i += 1
        processed += 1
    
    print(f"Parsing completed! Found {len(vendors)} vendors.")
    return vendors

def save_to_csv(vendors, output_path):
    """Save vendors data to CSV file"""
    if not vendors:
        print("No vendors found to save")
        return
    
    try:
        print(f"Saving {len(vendors)} vendors to CSV file...")
        with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['PEN', 'Vendor Name']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            
            writer.writeheader()
            for vendor in vendors:
                writer.writerow(vendor)
        
        print(f"Successfully saved {len(vendors)} vendors to {output_path}")
    except Exception as e:
        print(f"Error saving CSV file: {e}")
        sys.exit(1)

def main():
    """Main function"""
    print("=== Vendor OID Catalog Tool ===")
    print()
    
    # Load configuration
    config = load_config()
    
    # Get settings from config
    url = config.get('VENDOR_OID_CATALOG', 'url')
    output_prefix = config.get('VENDOR_OID_CATALOG', 'output_filename_prefix')
    timestamp_format = config.get('OUTPUT_FORMATS', 'timestamp_format')
    
    # Create output folder structure
    base_output_folder = config.get('GENERAL', 'output_folder', fallback='results')
    vendor_oid_folder = os.path.join(base_output_folder, 'Vendor OIDs')
    
    if not os.path.exists(vendor_oid_folder):
        print(f"Creating output directory: {vendor_oid_folder}")
        os.makedirs(vendor_oid_folder)
    
    # Generate timestamp
    timestamp = datetime.now().strftime(timestamp_format)
    output_filename = f"{output_prefix}-{timestamp}.csv"
    output_path = os.path.join(vendor_oid_folder, output_filename)
    
    print(f"Output file: {output_path}")
    print()
    
    # Download and parse enterprise numbers
    content = download_enterprise_numbers(url)
    print()
    vendors = parse_enterprise_numbers(content)
    print()
    
    if not vendors:
        print("No vendors found in the downloaded content")
        input("Press any key to continue...")
        sys.exit(1)
    
    # Save to CSV
    save_to_csv(vendors, output_path)
    print()
    
    print("=" * 50)
    print("PROCESS COMPLETED SUCCESSFULLY!")
    print(f"Found {len(vendors)} vendors")
    print(f"Results saved to: {output_path}")
    print("=" * 50)
    print()
    input("Press any key to continue...")

if __name__ == "__main__":
    main()
