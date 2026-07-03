# CSV Diff Tool

A simple GUI tool to compare two CSV files and highlight differences.

## Features

- **File Browser**: Easy selection of two CSV files to compare
- **Smart Key Detection**: Automatically detects common key columns (Switch IP, MAC Address, etc.)
- **Detailed Comparison**: Shows differences in structure, data, and individual values
- **Case Sensitivity**: Option to enable/disable case-sensitive comparison
- **Pagination**: Navigate through all differences with Previous/Next buttons
- **Configurable Page Size**: Choose 25, 50, 100, or 200 items per page
- **Comprehensive Report**: Detailed analysis with statistics and differences

## How to Use

1. **Launch the Tool**: Run `CSV Diff Tool.exe`
2. **Select Files**: 
   - Click "Browse" next to "File 1" to select the first CSV file
   - Click "Browse" next to "File 2" to select the second CSV file
3. **Choose Key Column**: Select the column that should be used to match rows between files
4. **Set Options**: Check "Case Sensitive" if you want exact case matching
5. **Compare**: Click "Compare Files" to generate the difference report
6. **Navigate Results**: Use Previous/Next buttons to browse through all differences
7. **Adjust Page Size**: Change "Items per page" to show more or fewer differences per page

## Key Column Selection

The tool automatically suggests common key columns:
- **Switch IP** - For network scan results
- **MAC Address** - For device identification
- **Port** - For port-specific data
- **Hostname** - For device names

## Report Sections

### File Statistics
- Number of rows and columns in each file
- Basic file information

### Column Comparison
- **Common columns**: Columns present in both files
- **Only in File 1**: Columns unique to the first file
- **Only in File 2**: Columns unique to the second file

### Row Comparison
- **Common keys**: Rows with matching key values
- **Only in File 1**: Rows unique to the first file
- **Only in File 2**: Rows unique to the second file

### Detailed Differences
- Shows specific value changes for common rows
- Displays old value → new value format
- **Pagination**: Navigate through ALL differences (no 50-item limit)
- **Configurable Page Size**: 25, 50, 100, or 200 items per page

## Use Cases

- **Network Scan Comparison**: Compare different versions of switch port mappings
- **Asset List Updates**: See what devices were added/removed/changed
- **Configuration Changes**: Track changes in network configurations
- **Data Validation**: Verify data integrity between exports

## Example Output

```
CSV COMPARISON REPORT
================================================================================
Generated: 2025-09-10 16:55:18
Key Column: Switch IP
Case Sensitive: False

FILE STATISTICS:
----------------------------------------
File 1: 7 rows, 8 columns
File 2: 9 rows, 8 columns

COLUMN COMPARISON:
----------------------------------------
Common columns: 8
  Hostname, IP Address, MAC Address, Port, Switch IP, Switch Name, Vendor, VLAN ID

ROW COMPARISON:
----------------------------------------
Common keys: 6
Only in File 1: 0
Only in File 2: 3

DETAILED DIFFERENCES IN COMMON ROWS:
----------------------------------------
Key: 192.0.2.101
    Hostname: 'B2-D-C16 -D30 ROTANA AREA' → 'B2-D-C16 -D30 ROTANA AREA UPDATED'

Key: 192.0.2.102
    Hostname: 'B2-D-C02 - ELEVATOR ROOM' → 'B2-D-C02 - ELEVATOR ROOM UPDATED'
```

## Requirements

- Windows 10/11
- No additional software required (standalone executable)

## File Location

The executable is located at:
`C:\Users\administrator.ADMSECURITY\Desktop\Switch Port Mapper\Network Tools\dist\CSV Diff Tool.exe`
