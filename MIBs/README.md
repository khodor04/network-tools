# MIBs Directory

This directory contains Management Information Base (MIB) files for different network equipment vendors. MIBs help decode SNMP data properly and resolve encoding issues.

## Directory Structure

```
MIBs/
├── HP/                 # HP/ProCurve MIBs
├── Aruba/              # Aruba Networks MIBs  
├── D-Link/             # D-Link MIBs
├── Allied-Telesis/     # Allied Telesis MIBs
├── Standard/           # Standard RFC MIBs
└── README.md           # This file
```

## How MIBs Help with Encoding Issues

1. **Proper Data Type Recognition**: MIBs define the correct data types for SNMP values
2. **Character Encoding**: MIBs specify how text strings should be decoded
3. **OID Resolution**: MIBs provide human-readable names for OIDs
4. **Value Interpretation**: MIBs help interpret numeric values correctly

## Downloading MIBs

### HP/Aruba MIBs
- **HP**: https://support.hpe.com/hpesc/public/swd/detail?swItemId=MTX_2c4b4b4b4b4b4b4b
- **Aruba**: https://support.arubanetworks.com/DownloadCenter/
- Look for "SNMP MIBs" or "Management Information Base" downloads

### D-Link MIBs
- **D-Link**: https://www.dlink.com/en/support/technical-documents
- Search for "MIB" or "SNMP" in the technical documents section

### Allied Telesis MIBs
- **Allied Telesis**: https://www.alliedtelesis.com/support/mibs
- Download the MIB package for your switch model

### Standard MIBs
- **RFC 1213 (MIB-II)**: https://tools.ietf.org/html/rfc1213
- **RFC 2863 (IF-MIB)**: https://tools.ietf.org/html/rfc2863
- **RFC 2674 (Q-BRIDGE-MIB)**: https://tools.ietf.org/html/rfc2674

## Installing MIBs

1. Download the MIB files from the vendor websites
2. Place them in the appropriate vendor directory (e.g., `HP/`, `Aruba/`, etc.)
3. Ensure files have `.mib` extension
4. Run the enhanced SNMP test to verify MIB loading

## Example MIB Files to Download

### For HP Switches (like your HP-CORE-SWITCH):
- `HP-ICF-ENTITY-MIB.mib`
- `HP-ICF-OID.mib`
- `HP-ICF-VLAN-MIB.mib`
- `HP-ICF-INTERFACE-MIB.mib`

### For Aruba Switches (like your Storage-SW1):
- `ARUBA-ICF-ENTITY-MIB.mib`
- `ARUBA-ICF-VLAN-MIB.mib`
- `ARUBA-ICF-INTERFACE-MIB.mib`

### For D-Link Switches (like your B2-SW-1):
- `DLINK-ENTITY-MIB.mib`
- `DLINK-VLAN-MIB.mib`
- `DLINK-INTERFACE-MIB.mib`

## Testing MIB Support

Run the enhanced SNMP test to see MIB support in action:

```bash
python enhanced_snmp_test.py
```

This will:
1. Load available MIBs
2. Test SNMP queries with proper decoding
3. Show OID resolution
4. Display properly decoded VLAN names and other data

## Benefits of Using MIBs

1. **Resolves Encoding Issues**: VLAN names and other text fields will display correctly
2. **Better Data Interpretation**: Numeric values are properly interpreted
3. **Human-Readable OIDs**: OIDs are converted to meaningful names
4. **Vendor-Specific Features**: Access to vendor-specific SNMP data
5. **Improved Debugging**: Better error messages and data validation

## Troubleshooting

### Common Issues:
1. **MIBs not loading**: Check file format and encoding
2. **Still getting garbled text**: Ensure correct MIB files are downloaded
3. **OID resolution failing**: Verify MIB file contains the required OID definitions

### File Format Requirements:
- Files must have `.mib` extension
- Files should be in ASCII or UTF-8 encoding
- Files should contain valid MIB definitions

## Next Steps

1. Download MIBs for your specific switch models
2. Place them in the appropriate directories
3. Run the enhanced SNMP test
4. Update your switch scanners to use MIB support
5. Enjoy properly decoded SNMP data!
