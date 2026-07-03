#!/usr/bin/env python3
"""
Test port mapper on a single switch
"""

import sys
import os
sys.path.append(os.path.dirname(__file__))

from switch_port_mapper import get_switch_ports, load_mac_oui_database, get_arp_table

# Test on one switch
print("Testing on 192.0.2.1...")

# Load vendor database
oui_db = load_mac_oui_database()

# Get ARP from core switch
core_arp = get_arp_table("192.0.2.1")
print(f"Core ARP: {len(core_arp)} entries")

# Test port mapping
result = get_switch_ports("192.0.2.1", "HP-CORE-SWITCH", core_arp, oui_db)
print(f"\nResult: {len(result)} port mappings")
for i, port in enumerate(result[:5]):  # Show first 5
    print(f"  {i+1}: {port}")
