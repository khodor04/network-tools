# SNMP Tools Guide

This guide explains the SNMP tools available for testing OIDs on network switches.

## Available Tools

### 1. GUI Tool (Recommended)
**File:** `snmp_oid_gui.py`
**Usage:** `python snmp_oid_gui.py`

A graphical interface with:
- Input fields for Switch IP, Community, and OID
- GET/WALK operation selection
- Preset OID buttons for common tests
- Real-time results display
- Copy results to clipboard

### 2. Command Line Tools

#### Quick Test Tool
**File:** `quick_oid_test.py`
**Usage:** `python quick_oid_test.py <host_ip> <oid> [community] [get|walk]`

Examples:
```bash
python quick_oid_test.py 192.0.2.200 1.3.6.1.2.1.1.5.0
python quick_oid_test.py 192.0.2.200 1.3.6.1.2.1.1 public get
python quick_oid_test.py 192.0.2.200 1.0.8802.1.1.2.1.4.1.1.9 public walk
```

#### SNMP Walker Tool
**File:** `snmp_walker.py`
**Usage:** `python snmp_walker.py -c public <host_ip> <oid>`

#### Comprehensive Test Tool
**File:** `comprehensive_oid_test.py`
**Usage:** `python comprehensive_oid_test.py <host_ip> <community>`

## Common OIDs Used by Switch IP Scanner

### System Information (MIB-II Standard)
| OID | Name | Purpose | Information Provided |
|-----|------|---------|---------------------|
| `1.3.6.1.2.1.1.1.0` | **sysDescr** | System Description | Device model, firmware version, hardware details |
| `1.3.6.1.2.1.1.5.0` | **sysName** | System Name | Device hostname/name |
| `1.3.6.1.2.1.1.4.0` | **sysContact** | System Contact | Contact information |
| `1.3.6.1.2.1.1.6.0` | **sysLocation** | System Location | Physical location |
| `1.3.6.1.2.1.1.7.0` | **sysServices** | System Services | Available services |
| `1.3.6.1.2.1.1.3.0` | **sysUpTime** | System Uptime | Device uptime in hundredths of seconds |

### ARP Table (MIB-II Standard)
| OID | Name | Purpose | Information Provided |
|-----|------|---------|---------------------|
| `1.3.6.1.2.1.4.22.1.2` | **ipNetToMediaPhysAddress** | ARP Table MAC Addresses | MAC addresses for IP addresses |
| `1.3.6.1.2.1.4.22.1.3` | **ipNetToMediaNetAddress** | ARP Table IP Addresses | IP addresses in ARP table |

### LLDP Neighbors (IEEE 802.1AB Standard)
| OID | Name | Purpose | Information Provided |
|-----|------|---------|---------------------|
| `1.0.8802.1.1.2.1.4.1.1.9` | **lldpRemSysName** | LLDP Remote System Names | Names of connected devices |
| `1.0.8802.1.1.2.1.4.1.1.7` | **lldpRemPortId** | LLDP Remote Port IDs | Port identifiers of connected devices |
| `1.0.8802.1.1.2.1.4.1.1.5` | **lldpRemChassisId** | LLDP Remote Chassis IDs | Chassis identifiers of connected devices |
| `1.0.8802.1.1.2.1.4.1.1.8` | **lldpRemPortDesc** | LLDP Remote Port Descriptions | Port descriptions of connected devices |
| `1.0.8802.1.1.2.1.4.1.1.4` | **lldpRemPortSubType** | LLDP Remote Port Subtypes | Port subtypes of connected devices |

### Interface Information (MIB-II Standard)
| OID | Name | Purpose | Information Provided |
|-----|------|---------|---------------------|
| `1.3.6.1.2.1.2.2.1.2` | **ifDescr** | Interface Descriptions | Port descriptions |
| `1.3.6.1.2.1.2.2.1.7` | **ifAdminStatus** | Interface Administrative Status | Port admin status (1=up, 2=down) |
| `1.3.6.1.2.1.2.2.1.8` | **ifOperStatus** | Interface Operational Status | Port operational status (1=up, 2=down) |

## Quick Test Examples

### Test System Information
```bash
# Get system name
python quick_oid_test.py 192.0.2.200 1.3.6.1.2.1.1.5.0

# Get system description
python quick_oid_test.py 192.0.2.200 1.3.6.1.2.1.1.1.0

# Walk all system information
python quick_oid_test.py 192.0.2.200 1.3.6.1.2.1.1 public walk
```

### Test ARP Table
```bash
# Walk ARP table (MAC addresses)
python quick_oid_test.py 192.0.2.200 1.3.6.1.2.1.4.22.1.2 public walk
```

### Test LLDP Neighbors
```bash
# Walk LLDP neighbor names
python quick_oid_test.py 192.0.2.200 1.0.8802.1.1.2.1.4.1.1.9 public walk
```

### Test Interface Information
```bash
# Walk interface descriptions
python quick_oid_test.py 192.0.2.200 1.3.6.1.2.1.2.2.1.2 public walk

# Walk interface operational status
python quick_oid_test.py 192.0.2.200 1.3.6.1.2.1.2.2.1.8 public walk
```

## Understanding OID Results

### System Information Results
- **sysDescr**: Contains device model, firmware version, and hardware details
- **sysName**: Device hostname (e.g., "HP-CORE-SWITCH", "GF-SW7-ELE-RM")
- **sysUpTime**: Device uptime in hundredths of seconds (divide by 100 for seconds)

### ARP Table Results
- Format: `ifIndex.ipAddress = MAC_Address`
- Example: `102.192.0.2.1 = F8:60:F0:59:5D:3F`
- Shows which MAC addresses are learned on which interfaces

### LLDP Results
- Format: `timeMark.localPortNum.remoteIndex = Device_Name`
- Example: `0.49.1 = HP-CORE-SWITCH`
- Shows connected devices and their names

### Interface Results
- **ifDescr**: Port descriptions (e.g., "1/A1", "GigabitEthernet1/0/1")
- **ifOperStatus**: 1 = Up, 2 = Down
- **ifAdminStatus**: 1 = Up, 2 = Down

## Troubleshooting

### Common Issues
1. **Timeout errors**: Increase timeout in the tool or check network connectivity
2. **No data returned**: Check if the OID exists on the device
3. **Permission denied**: Verify SNMP community string
4. **Connection refused**: Check if SNMP is enabled on the device

### Tips
- Use GET for single values (OIDs ending in .0)
- Use WALK for tables (OIDs not ending in .0)
- Start with basic system information OIDs to verify connectivity
- Check device documentation for vendor-specific OIDs

## Switch IP Scanner Integration

These OIDs are used by the Switch IP Scanner to:
1. **Identify devices**: sysDescr and sysName
2. **Resolve MAC addresses**: ARP table OIDs
3. **Discover topology**: LLDP neighbor OIDs
4. **Check port status**: Interface status OIDs

The scanner combines this information to create a comprehensive network inventory.
