# MIB Download Guide

## Standard MIBs
These are automatically created as placeholders. Download actual MIBs from:
- IETF RFCs: https://www.ietf.org/rfc/
- SNMP MIBs: https://www.oidview.com/mibs/

## Vendor MIBs

### Allied Telesis
- **Website**: https://www.alliedtelesis.com/support/software/mibs
- **Base OID**: 1.3.6.1.4.1.207.1
- **Common Models**: AT-SG8000, AT-SG6000, AT-SG5000, AT-SG4000, AT-SG3000
- **Look for**: Firmware downloads containing MIB files

### HPE (Hewlett Packard Enterprise)
- **Website**: https://h10145.www1.hpe.com/downloads/
- **Base OID**: 1.3.6.1.4.1.11.2
- **Search for**: "MIB", "SNMP", "ProCurve", "Aruba"
- **Common Models**: ProCurve, Aruba switches

### Aruba Networks
- **Website**: https://support.arubanetworks.com/Downloads
- **Base OID**: 1.3.6.1.4.1.14823
- **Search for**: Switch firmware, MIB downloads
- **Common Models**: ArubaOS switches

### Cisco
- **Website**: https://www.cisco.com/c/en/us/support/index.html
- **Base OID**: 1.3.6.1.4.1.9
- **Search for**: "MIB" in support downloads
- **Common Models**: Catalyst, Nexus switches

### D-Link
- **Website**: https://support.dlink.com/
- **Base OID**: 1.3.6.1.4.1.171
- **Search for**: Switch firmware downloads
- **Common Models**: DES-3528, DES-3552, etc.

## Installation Steps
1. Download MIB files from vendor websites
2. Place them in the appropriate vendor folder (MIBs/Vendor/)
3. Update your SNMP tools to use these MIBs
4. Test with your network devices

## Testing MIBs
Use the test scripts to verify MIB functionality:
- `test_useful_dlink_oids.py` - Test D-Link MIBs
- `enhanced_snmp_test.py` - Test with MIB resolution
- `mib_manager.py` - Manage and load MIBs

## Common OID Patterns
- **System Info**: 1.3.6.1.2.1.1.x
- **Interfaces**: 1.3.6.1.2.1.2.x
- **VLANs**: 1.3.6.1.2.1.17.7.1.4.x
- **PoE**: Vendor-specific (e.g., 1.3.6.1.4.1.171.12.24.x for D-Link)
- **Cable Diagnostics**: Vendor-specific
- **Port Security**: Vendor-specific
