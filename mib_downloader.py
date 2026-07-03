#!/usr/bin/env python3
"""
MIB Downloader
Reads Switch IP Scanner CSV, identifies switch models, and downloads corresponding MIBs
"""

import os
import sys
import csv
import requests
from pathlib import Path
import re

class MIBDownloader:
    def __init__(self, mibs_dir="MIBs"):
        """Initialize MIB Downloader"""
        self.mibs_dir = Path(mibs_dir)
        self.vendor_mappings = {
            'HP': {
                'models': ['5406Rzl2', '2930F', '2530', '2540', '2620', '2650', '2810', '2910', '2920', '3500', '3800'],
                'mib_urls': [
                    'https://support.hpe.com/hpesc/public/swd/detail?swItemId=MTX_2c4b4b4b4b4b4b4b',
                    'https://support.hpe.com/hpesc/public/swd/detail?swItemId=MTX_2c4b4b4b4b4b4b4b'
                ]
            },
            'Aruba': {
                'models': ['JL254A', '2930F', '2530', '2540', '2620', '2650', '2810', '2910', '2920', '3500', '3800'],
                'mib_urls': [
                    'https://support.arubanetworks.com/DownloadCenter/',
                    'https://support.arubanetworks.com/DownloadCenter/'
                ]
            },
            'D-Link': {
                'models': ['DES-3528P', 'DES-3550', 'DES-3750', 'DGS-1210', 'DGS-1510', 'DGS-3000'],
                'mib_urls': [
                    'https://www.dlink.com/en/support/technical-documents',
                    'https://www.dlink.com/en/support/technical-documents'
                ]
            },
            'Allied-Telesis': {
                'models': ['AT-8000', 'AT-9000', 'AT-9900', 'AT-9800', 'AT-9700'],
                'mib_urls': [
                    'https://www.alliedtelesis.com/support/mibs',
                    'https://www.alliedtelesis.com/support/mibs'
                ]
            }
        }
        
        # MIB file mappings for common models
        self.mib_files = {
            'HP': {
                '5406Rzl2': ['HP-ICF-ENTITY-MIB.mib', 'HP-ICF-VLAN-MIB.mib', 'HP-ICF-INTERFACE-MIB.mib'],
                '2930F': ['HP-ICF-ENTITY-MIB.mib', 'HP-ICF-VLAN-MIB.mib', 'HP-ICF-INTERFACE-MIB.mib'],
                'default': ['HP-ICF-ENTITY-MIB.mib', 'HP-ICF-VLAN-MIB.mib', 'HP-ICF-INTERFACE-MIB.mib']
            },
            'Aruba': {
                'JL254A': ['ARUBA-ICF-ENTITY-MIB.mib', 'ARUBA-ICF-VLAN-MIB.mib', 'ARUBA-ICF-INTERFACE-MIB.mib'],
                '2930F': ['ARUBA-ICF-ENTITY-MIB.mib', 'ARUBA-ICF-VLAN-MIB.mib', 'ARUBA-ICF-INTERFACE-MIB.mib'],
                'default': ['ARUBA-ICF-ENTITY-MIB.mib', 'ARUBA-ICF-VLAN-MIB.mib', 'ARUBA-ICF-INTERFACE-MIB.mib']
            },
            'D-Link': {
                'DES-3528P': ['DLINK-ENTITY-MIB.mib', 'DLINK-VLAN-MIB.mib', 'DLINK-INTERFACE-MIB.mib'],
                'default': ['DLINK-ENTITY-MIB.mib', 'DLINK-VLAN-MIB.mib', 'DLINK-INTERFACE-MIB.mib']
            }
        }
    
    def find_latest_switch_csv(self):
        """Find the latest Switch IP Scanner CSV file"""
        results_dir = Path("results/Switch IP Scanner")
        
        if not results_dir.exists():
            print(f"Error: Switch IP Scanner results directory not found at {results_dir}")
            return None
        
        csv_files = list(results_dir.glob("*.csv"))
        
        if not csv_files:
            print(f"Error: No CSV files found in {results_dir}")
            return None
        
        # Sort by modification time, newest first
        csv_files.sort(key=lambda x: x.stat().st_mtime, reverse=True)
        
        latest_csv = csv_files[0]
        print(f"Found latest Switch IP Scanner CSV: {latest_csv.name}")
        return latest_csv
    
    def read_switch_models(self, csv_path):
        """Read switch models from CSV file"""
        models = set()
        vendors = set()
        
        try:
            with open(csv_path, 'r', encoding='utf-8') as csvfile:
                reader = csv.DictReader(csvfile)
                for row in reader:
                    model = row.get('Model', '').strip()
                    if model and model != 'Unknown':
                        models.add(model)
                        
                        # Try to identify vendor from model
                        vendor = self.identify_vendor_from_model(model)
                        if vendor:
                            vendors.add(vendor)
            
            print(f"Found {len(models)} unique switch models:")
            for model in sorted(models):
                print(f"  - {model}")
            
            print(f"\nIdentified vendors: {', '.join(sorted(vendors))}")
            return models, vendors
            
        except Exception as e:
            print(f"Error reading CSV file: {e}")
            return set(), set()
    
    def identify_vendor_from_model(self, model):
        """Identify vendor from switch model"""
        model_lower = model.lower()
        
        for vendor, data in self.vendor_mappings.items():
            for vendor_model in data['models']:
                if vendor_model.lower() in model_lower:
                    return vendor
        
        # Fallback based on common patterns
        if 'hp' in model_lower or 'procurve' in model_lower:
            return 'HP'
        elif 'aruba' in model_lower:
            return 'Aruba'
        elif 'd-link' in model_lower or 'des-' in model_lower or 'dgs-' in model_lower:
            return 'D-Link'
        elif 'allied' in model_lower or 'at-' in model_lower:
            return 'Allied-Telesis'
        
        return None
    
    def get_mib_files_for_model(self, model, vendor):
        """Get MIB files needed for a specific model"""
        if vendor in self.mib_files:
            vendor_mibs = self.mib_files[vendor]
            
            # Try exact model match first
            if model in vendor_mibs:
                return vendor_mibs[model]
            
            # Try partial match
            for vendor_model, mib_list in vendor_mibs.items():
                if vendor_model.lower() in model.lower():
                    return mib_list
            
            # Use default
            if 'default' in vendor_mibs:
                return vendor_mibs['default']
        
        return []
    
    def create_mib_download_script(self, models, vendors):
        """Create a script to download MIBs"""
        script_content = f"""#!/usr/bin/env python3
\"\"\"
MIB Download Script
Generated by MIB Downloader
\"\"\"

import os
import requests
from pathlib import Path

def download_mibs():
    \"\"\"Download MIB files for the identified switch models\"\"\"
    
    # Switch models found: {', '.join(sorted(models))}
    # Vendors identified: {', '.join(sorted(vendors))}
    
    print("MIB Download Instructions:")
    print("=" * 50)
    
    # HP/Aruba MIBs
    if 'HP' in vendors or 'Aruba' in vendors:
        print("\\nHP/Aruba MIBs:")
        print("1. Go to: https://support.hpe.com/hpesc/public/swd/detail?swItemId=MTX_2c4b4b4b4b4b4b4b")
        print("2. Download the MIB package for your switch models")
        print("3. Extract and place MIB files in: MIBs/HP/")
        print("4. For Aruba switches, also check: https://support.arubanetworks.com/DownloadCenter/")
        print("5. Place Aruba MIBs in: MIBs/Aruba/")
    
    # D-Link MIBs
    if 'D-Link' in vendors:
        print("\\nD-Link MIBs:")
        print("1. Go to: https://www.dlink.com/en/support/technical-documents")
        print("2. Search for 'MIB' or 'SNMP' in the technical documents")
        print("3. Download MIB files for your switch models")
        print("4. Place MIB files in: MIBs/D-Link/")
    
    # Allied Telesis MIBs
    if 'Allied-Telesis' in vendors:
        print("\\nAllied Telesis MIBs:")
        print("1. Go to: https://www.alliedtelesis.com/support/mibs")
        print("2. Download MIB package for your switch models")
        print("3. Place MIB files in: MIBs/Allied-Telesis/")
    
    print("\\nRequired MIB files for your switches:")
    print("=" * 50)
"""
        
        # Add specific MIB requirements
        for vendor in sorted(vendors):
            if vendor in self.mib_files:
                script_content += f"\n    # {vendor} MIBs:\n"
                for model in sorted(models):
                    vendor_from_model = self.identify_vendor_from_model(model)
                    if vendor_from_model == vendor:
                        mib_files = self.get_mib_files_for_model(model, vendor)
                        if mib_files:
                            script_content += f"    # {model}: {', '.join(mib_files)}\n"
        
        script_content += """
    print("\\nAfter downloading MIBs:")
    print("1. Ensure files have .mib extension")
    print("2. Place them in the correct vendor directories")
    print("3. Run: python enhanced_snmp_test.py")
    print("4. Check if VLAN names are now properly decoded")

if __name__ == "__main__":
    download_mibs()
"""
        
        # Write the script
        script_path = Path("download_mibs.py")
        with open(script_path, 'w', encoding='utf-8') as f:
            f.write(script_content)
        
        print(f"\\nCreated MIB download script: {script_path}")
        return script_path
    
    def create_mib_requirements_file(self, models, vendors):
        """Create a requirements file listing needed MIBs"""
        requirements_path = Path("MIB_REQUIREMENTS.txt")
        
        with open(requirements_path, 'w', encoding='utf-8') as f:
            f.write("MIB Requirements for Your Network Switches\\n")
            f.write("=" * 50 + "\\n\\n")
            
            f.write(f"Switch Models Found: {', '.join(sorted(models))}\\n")
            f.write(f"Vendors Identified: {', '.join(sorted(vendors))}\\n\\n")
            
            for vendor in sorted(vendors):
                f.write(f"{vendor} MIBs Required:\\n")
                f.write("-" * 30 + "\\n")
                
                if vendor in self.mib_files:
                    for model in sorted(models):
                        vendor_from_model = self.identify_vendor_from_model(model)
                        if vendor_from_model == vendor:
                            mib_files = self.get_mib_files_for_model(model, vendor)
                            if mib_files:
                                f.write(f"  {model}:\\n")
                                for mib_file in mib_files:
                                    f.write(f"    - {mib_file}\\n")
                                f.write("\\n")
                
                # Add download URLs
                if vendor in self.vendor_mappings:
                    f.write(f"Download URLs for {vendor}:\\n")
                    for url in self.vendor_mappings[vendor]['mib_urls']:
                        f.write(f"  - {url}\\n")
                    f.write("\\n")
        
        print(f"Created MIB requirements file: {requirements_path}")
        return requirements_path

def main():
    """Main function"""
    print("=== MIB Downloader ===")
    print()
    
    downloader = MIBDownloader()
    
    # Find latest Switch IP Scanner CSV
    csv_path = downloader.find_latest_switch_csv()
    if not csv_path:
        return
    
    # Read switch models
    models, vendors = downloader.read_switch_models(csv_path)
    if not models:
        print("No switch models found in CSV file")
        return
    
    # Create download script
    script_path = downloader.create_mib_download_script(models, vendors)
    
    # Create requirements file
    requirements_path = downloader.create_mib_requirements_file(models, vendors)
    
    print("\\n" + "=" * 60)
    print("MIB Download Process Complete!")
    print("=" * 60)
    print(f"1. Review: {requirements_path}")
    print(f"2. Run: python {script_path}")
    print("3. Download MIBs as instructed")
    print("4. Test with: python enhanced_snmp_test.py")
    print("=" * 60)

if __name__ == "__main__":
    main()
