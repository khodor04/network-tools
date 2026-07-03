#!/usr/bin/env python3

import sys
import os
sys.path.append(os.path.dirname(__file__))

from mac_discovery import load_mac_oui_database

# Test the vendor lookup with the exact MACs from the image
test_macs = [
    "00:04:63:3",
    "E4:30:22:2", 
    "00:04:63:4",
    "00:04:63:5",
    "00:09:18:6",
    "E4:30:22:E"
]

print("Loading OUI database...")
oui_db = load_mac_oui_database()
print(f"Loaded {len(oui_db)} entries")

print("\nTesting MAC addresses from the image:")
for mac in test_macs:
    # Extract OUI (first 3 octets)
    oui = mac[:8]  # "00:04:63" from "00:04:63:4"
    vendor = oui_db.get(oui, "Unknown")
    print(f"{mac} -> OUI: {oui} -> {vendor}")

# Also test the exact OUI we know should work
print(f"\nDirect test: 00:04:63 -> {oui_db.get('00:04:63', 'NOT FOUND')}")
