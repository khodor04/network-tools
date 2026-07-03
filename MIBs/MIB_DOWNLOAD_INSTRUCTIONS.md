# MIB Download Instructions

## Standard MIBs
These are automatically downloaded from public repositories.

## Vendor MIBs
Download actual MIB files from vendor websites:

### Allied Telesis
- URL: https://www.alliedtelesis.com/support/software/mibs
- Look for firmware downloads for your switch model
- Common models: AT-SG8000, AT-SG6000, AT-SG5000, AT-SG4000, AT-SG3000

### HPE (Hewlett Packard Enterprise)
- URL: https://h10145.www1.hpe.com/downloads/
- Search for "MIB" or "SNMP" in software downloads
- Look for ProCurve or Aruba switch firmware

### Aruba Networks
- URL: https://support.arubanetworks.com/Downloads
- Search for switch firmware or MIB downloads
- Look for ArubaOS downloads

### Cisco
- URL: https://www.cisco.com/c/en/us/support/index.html
- Search for "MIB" in support downloads
- Available in public repositories (already downloaded)

## Installation
1. Download MIB files from vendor websites
2. Place them in the appropriate vendor folder
3. Update your SNMP tools to use these MIBs for better OID resolution

## Base OIDs
- Allied Telesis: 1.3.6.1.4.1.207.1
- HPE: 1.3.6.1.4.1.11.2
- Aruba: 1.3.6.1.4.1.14823
- Cisco: 1.3.6.1.4.1.9
- D-Link: 1.3.6.1.4.1.171
