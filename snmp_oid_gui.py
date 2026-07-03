#!/usr/bin/env python3
"""
SNMP OID GUI Tool
Mini GUI for testing SNMP OIDs on switches
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog, simpledialog
import threading
import json
import os
from pysnmp.hlapi import *

class SNMPOIDGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("SNMP OID Tester")
        self.root.geometry("800x600")
        
        # Stop flag for canceling operations
        self.stop_flag = False
        
        # Custom OID configurations
        self.custom_configs = []
        self.config_file = "snmp_oid_configs.json"
        
        # Create main frame
        main_frame = ttk.Frame(root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        main_frame.rowconfigure(4, weight=1)
        
        # Title
        title_label = ttk.Label(main_frame, text="SNMP OID Tester", font=("Arial", 16, "bold"))
        title_label.grid(row=0, column=0, columnspan=3, pady=(0, 20))
        
        # Switch IP
        ttk.Label(main_frame, text="Switch IP:").grid(row=1, column=0, sticky=tk.W, padx=(0, 10))
        self.ip_var = tk.StringVar(value="192.0.2.1")
        ip_entry = ttk.Entry(main_frame, textvariable=self.ip_var, width=20)
        ip_entry.grid(row=1, column=1, sticky=(tk.W, tk.E), padx=(0, 10))
        
        # Community
        ttk.Label(main_frame, text="Community:").grid(row=1, column=2, sticky=tk.W, padx=(10, 0))
        self.community_var = tk.StringVar(value="public")
        community_entry = ttk.Entry(main_frame, textvariable=self.community_var, width=15)
        community_entry.grid(row=1, column=3, sticky=tk.W)
        
        # OID
        ttk.Label(main_frame, text="OID:").grid(row=2, column=0, sticky=tk.W, padx=(0, 10), pady=(10, 0))
        self.oid_var = tk.StringVar(value="1.3.6.1.2.1.1.1.0")
        oid_entry = ttk.Entry(main_frame, textvariable=self.oid_var, width=30)
        oid_entry.grid(row=2, column=1, columnspan=2, sticky=(tk.W, tk.E), padx=(0, 10), pady=(10, 0))
        
        # Operation type
        self.op_type_var = tk.StringVar(value="get")
        op_frame = ttk.Frame(main_frame)
        op_frame.grid(row=2, column=3, sticky=tk.W, pady=(10, 0))
        ttk.Radiobutton(op_frame, text="GET", variable=self.op_type_var, value="get").pack(side=tk.LEFT)
        ttk.Radiobutton(op_frame, text="WALK", variable=self.op_type_var, value="walk").pack(side=tk.LEFT, padx=(10, 0))
        
        # Buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.grid(row=3, column=0, columnspan=4, pady=(20, 10))
        
        self.test_button = ttk.Button(button_frame, text="Test OID", command=self.test_oid)
        self.test_button.pack(side=tk.LEFT, padx=(0, 10))
        
        self.stop_button = ttk.Button(button_frame, text="Stop", command=self.stop_test, state='disabled')
        self.stop_button.pack(side=tk.LEFT, padx=(0, 10))
        
        self.clear_button = ttk.Button(button_frame, text="Clear", command=self.clear_output)
        self.clear_button.pack(side=tk.LEFT, padx=(0, 10))
        
        self.copy_button = ttk.Button(button_frame, text="Copy Results", command=self.copy_results)
        self.copy_button.pack(side=tk.LEFT, padx=(0, 10))
        
        # Save/Load buttons
        self.save_button = ttk.Button(button_frame, text="Save Config", command=self.save_config)
        self.save_button.pack(side=tk.LEFT, padx=(0, 10))
        
        self.load_button = ttk.Button(button_frame, text="Load Config", command=self.load_config)
        self.load_button.pack(side=tk.LEFT, padx=(0, 10))
        
        self.manage_button = ttk.Button(button_frame, text="Manage Configs", command=self.manage_configs)
        self.manage_button.pack(side=tk.LEFT)
        
        # Output area
        ttk.Label(main_frame, text="Results:").grid(row=4, column=0, sticky=(tk.W, tk.N), pady=(10, 0))
        
        self.output_text = scrolledtext.ScrolledText(main_frame, width=80, height=20, wrap=tk.WORD)
        self.output_text.grid(row=4, column=1, columnspan=3, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(10, 0))
        
        # Status bar
        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(main_frame, textvariable=self.status_var, relief=tk.SUNKEN)
        status_bar.grid(row=5, column=0, columnspan=4, sticky=(tk.W, tk.E), pady=(10, 0))
        
        # Preset OIDs
        self.setup_preset_buttons(main_frame)
        
        # Load saved configurations
        self.load_saved_configs()
        
    def setup_preset_buttons(self, parent):
        """Setup preset OID buttons"""
        preset_frame = ttk.LabelFrame(parent, text="Preset OIDs", padding="5")
        preset_frame.grid(row=6, column=0, columnspan=4, sticky=(tk.W, tk.E), pady=(10, 0))
        
        presets = [
            ("System Info", "1.3.6.1.2.1.1"),
            ("System Name", "1.3.6.1.2.1.1.5.0"),
            ("System Description", "1.3.6.1.2.1.1.1.0"),
            ("ARP Table", "1.3.6.1.2.1.4.22.1.2"),
            ("LLDP Neighbors", "1.0.8802.1.1.2.1.4.1.1.9"),
            ("Interfaces", "1.3.6.1.2.1.2.2.1.2"),
            ("Interface Status", "1.3.6.1.2.1.2.2.1.8")
        ]
        
        for i, (name, oid) in enumerate(presets):
            btn = ttk.Button(preset_frame, text=name, 
                           command=lambda o=oid: self.set_oid(o))
            btn.grid(row=i//4, column=i%4, padx=2, pady=2, sticky=(tk.W, tk.E))
        
        # Configure grid weights for preset buttons
        for i in range(4):
            preset_frame.columnconfigure(i, weight=1)
    
    def set_oid(self, oid):
        """Set OID from preset button"""
        self.oid_var.set(oid)
        if oid.endswith('.0'):
            self.op_type_var.set("get")
        else:
            self.op_type_var.set("walk")
    
    def test_oid(self):
        """Test the specified OID"""
        ip = self.ip_var.get().strip()
        community = self.community_var.get().strip()
        oid = self.oid_var.get().strip()
        op_type = self.op_type_var.get()
        
        if not ip or not community or not oid:
            messagebox.showerror("Error", "Please fill in all fields")
            return
        
        # Ensure OID starts with a dot
        if not oid.startswith('.'):
            oid = '.' + oid
        
        # Reset stop flag and update UI
        self.stop_flag = False
        self.test_button.config(state='disabled')
        self.stop_button.config(state='normal')
        self.status_var.set("Testing...")
        
        # Run test in separate thread
        self.test_thread = threading.Thread(target=self._run_test, args=(ip, community, oid, op_type))
        self.test_thread.daemon = True
        self.test_thread.start()
    
    def stop_test(self):
        """Stop the current SNMP test"""
        self.stop_flag = True
        self.status_var.set("Stopping...")
        self.output_text.insert(tk.END, "\n*** STOP REQUESTED ***\n")
        self.output_text.see(tk.END)
    
    def _run_test(self, ip, community, oid, op_type):
        """Run the SNMP test in a separate thread"""
        try:
            self.output_text.insert(tk.END, f"SNMP {op_type.upper()} of OID: {oid}\n")
            self.output_text.insert(tk.END, f"Target Host: {ip}\n")
            self.output_text.insert(tk.END, f"SNMP Community: {community}\n")
            self.output_text.insert(tk.END, "=" * 80 + "\n")
            
            if op_type == "walk":
                self._snmp_walk(ip, community, oid)
            else:
                self._snmp_get(ip, community, oid)
            
            if not self.stop_flag:
                self.output_text.insert(tk.END, "\nEnd of Data\n")
                self.output_text.insert(tk.END, "=" * 80 + "\n\n")
            else:
                self.output_text.insert(tk.END, "\n*** OPERATION STOPPED ***\n")
                self.output_text.insert(tk.END, "=" * 80 + "\n\n")
            
            # Scroll to bottom
            self.output_text.see(tk.END)
            
        except Exception as e:
            self.output_text.insert(tk.END, f"Error: {str(e)}\n")
            self.output_text.insert(tk.END, "=" * 80 + "\n\n")
        
        finally:
            # Re-enable button
            self.root.after(0, self._test_complete)
    
    def _decode_snmp_octet_string(self, octet_string_value):
        """Decode pysnmp OctetString values to human-readable format"""
        try:
            # Handle pysnmp OctetString objects
            if hasattr(octet_string_value, 'asOctets'):
                raw_bytes = octet_string_value.asOctets()
            elif hasattr(octet_string_value, 'asNumbers'):
                # Convert from numbers to bytes
                raw_bytes = bytes(octet_string_value.asNumbers())
            else:
                raw_bytes = bytes(octet_string_value)
            
            # Skip empty or null values
            if not raw_bytes or len(raw_bytes) == 0:
                return "Unknown"
            
            # For ARP table MAC addresses, format as colon-separated hex
            if len(raw_bytes) == 6:
                mac_parts = [f"{b:02x}" for b in raw_bytes]
                return ":".join(mac_parts).upper()
            
            # Try UTF-8 decoding first
            try:
                decoded = raw_bytes.decode('utf-8', errors='ignore')
                # Clean up the decoded string
                decoded = decoded.strip()
                if decoded and len(decoded) > 0:
                    # Check if it contains only printable characters and is reasonable length
                    if all(ord(c) < 128 and (c.isprintable() or c.isspace()) for c in decoded) and len(decoded) < 100:
                        return decoded
            except:
                pass
            
            # Try to interpret as hex string and convert to MAC if appropriate
            try:
                hex_str = raw_bytes.hex()
                if len(hex_str) == 12:  # MAC address length
                    return ":".join([hex_str[i:i+2] for i in range(0, 12, 2)]).upper()
                elif len(hex_str) == 6:  # 3-byte MAC (truncated)
                    return ":".join([hex_str[i:i+2] for i in range(0, 6, 2)]).upper()
            except:
                pass
            
            # Try to clean up hex representation
            try:
                hex_str = raw_bytes.hex()
                # If it's a reasonable length hex string, try to format it
                if 6 <= len(hex_str) <= 20:
                    # Try to format as MAC address
                    if len(hex_str) == 12:
                        return ":".join([hex_str[i:i+2] for i in range(0, 12, 2)]).upper()
                    elif len(hex_str) == 6:
                        return ":".join([hex_str[i:i+2] for i in range(0, 6, 2)]).upper()
                    else:
                        # Just return the hex string
                        return hex_str.upper()
            except:
                pass
            
            # Try ASCII decoding with error replacement
            try:
                decoded = raw_bytes.decode('ascii', errors='replace')
                # Remove replacement characters and clean up
                decoded = decoded.replace('\ufffd', '').strip()
                if decoded and len(decoded) > 0:
                    return decoded
            except:
                pass
            
            # Last resort: return a generic device identifier
            return f"Device-{len(raw_bytes)}"
            
        except Exception as e:
            return "Unknown"

    def _decode_sys_services(self, value):
        """Convert sysServices number to readable switch type description"""
        try:
            services = int(value)
            
            # Define service layer flags
            PHYSICAL = 1      # Layer 1
            DATALINK = 2      # Layer 2  
            INTERNET = 4      # Layer 3
            END_TO_END = 8    # Layer 4
            APPLICATION = 16  # Layer 5-7
            
            # Check which layers are supported
            layers = []
            if services & PHYSICAL:
                layers.append("L1")
            if services & DATALINK:
                layers.append("L2")
            if services & INTERNET:
                layers.append("L3")
            if services & END_TO_END:
                layers.append("L4")
            if services & APPLICATION:
                layers.append("L5-7")
            
            # Determine switch type
            if services == 0:
                switch_type = "No Services"
            elif services == 2:
                switch_type = "Layer 2 Switch"
            elif services == 6:  # L1 + L2
                switch_type = "Layer 2 Switch"
            elif services == 14:  # L1 + L2 + L3
                switch_type = "Layer 3 Switch"
            elif services == 30:  # L1 + L2 + L3 + L4
                switch_type = "Layer 3+ Switch"
            elif services == 46:  # L1 + L2 + L3 + L4 + L5-7
                switch_type = "Full Stack Switch"
            elif services == 78:  # All services
                switch_type = "Core Switch (All Layers)"
            elif services == 74:  # L1 + L2 + L3 + L4
                switch_type = "Layer 3+ Switch"
            else:
                switch_type = f"Custom ({'+'.join(layers)})"
            
            return f"{services} ({switch_type})"
            
        except:
            return str(value)

    def _decode_snmp_value(self, value, oid_str=""):
        """Decode SNMP values with special handling for different data types"""
        try:
            # Handle ObjectIdentifier (sysObjectID, etc.) - convert to dot notation
            if hasattr(value, 'asTuple'):
                try:
                    # This is an ObjectIdentifier, convert to dot notation
                    oid_tuple = value.asTuple()
                    return '.'.join(str(x) for x in oid_tuple)
                except:
                    pass
            
            # Alternative method for ObjectIdentifier
            if hasattr(value, '__class__') and 'ObjectIdentifier' in str(value.__class__):
                try:
                    oid_tuple = value.asTuple()
                    return '.'.join(str(x) for x in oid_tuple)
                except:
                    pass
            
            # Handle sysServices - convert to readable switch type
            if "1.3.6.1.2.1.1.7.0" in str(oid_str) or "sysServices" in str(oid_str):
                try:
                    return self._decode_sys_services(value)
                except:
                    pass
            
            # Handle time ticks (sysUpTime, etc.) - convert to readable format
            if "1.3.6.1.2.1.1.3.0" in str(oid_str) or "sysUpTime" in str(oid_str):
                try:
                    # Time ticks are in hundredths of a second
                    ticks = int(value)
                    total_seconds = ticks // 100
                    
                    days = total_seconds // 86400
                    hours = (total_seconds % 86400) // 3600
                    minutes = (total_seconds % 3600) // 60
                    seconds = total_seconds % 60
                    
                    if days > 0:
                        return f"{days}d {hours:02d}h {minutes:02d}m {seconds:02d}s"
                    elif hours > 0:
                        return f"{hours:02d}h {minutes:02d}m {seconds:02d}s"
                    elif minutes > 0:
                        return f"{minutes:02d}m {seconds:02d}s"
                    else:
                        return f"{seconds:02d}s"
                except:
                    pass
            
            # Handle integer values (Integer32, Counter32, etc.)
            try:
                # Try to convert to int directly
                num_value = int(value)
                
                # If it's a large number that could be a time tick, try to format it
                if num_value > 1000000:  # Likely a time tick
                    total_seconds = num_value // 100
                    days = total_seconds // 86400
                    hours = (total_seconds % 86400) // 3600
                    minutes = (total_seconds % 3600) // 60
                    seconds = total_seconds % 60
                    
                    if days > 0:
                        return f"{days}d {hours:02d}h {minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                    elif hours > 0:
                        return f"{hours:02d}h {minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                    elif minutes > 0:
                        return f"{minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                    else:
                        return f"{seconds:02d}s ({num_value} ticks)"
                else:
                    return str(num_value)
            except:
                pass
            
            # Handle other integer values with asNumbers
            if hasattr(value, 'asNumbers'):
                try:
                    num_value = int(value)
                    # If it's a large number that could be a time tick, try to format it
                    if num_value > 1000000:  # Likely a time tick
                        total_seconds = num_value // 100
                        days = total_seconds // 86400
                        hours = (total_seconds % 86400) // 3600
                        minutes = (total_seconds % 3600) // 60
                        seconds = total_seconds % 60
                        
                        if days > 0:
                            return f"{days}d {hours:02d}h {minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                        elif hours > 0:
                            return f"{hours:02d}h {minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                        elif minutes > 0:
                            return f"{minutes:02d}m {seconds:02d}s ({num_value} ticks)"
                        else:
                            return f"{seconds:02d}s ({num_value} ticks)"
                    else:
                        return str(num_value)
                except:
                    pass
            
            # For other values, use the standard octet string decoding
            return self._decode_snmp_octet_string(value)
            
        except Exception as e:
            return "Unknown"

    def _snmp_walk(self, ip, community, oid):
        """Perform SNMP walk"""
        for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((ip, 161), timeout=5, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
            lexicographicMode=False):
            
            # Check for stop flag
            if self.stop_flag:
                self.output_text.insert(tk.END, "\n*** WALK STOPPED BY USER ***\n")
                break
                
            if errorIndication:
                self.output_text.insert(tk.END, f"Error: {errorIndication}\n")
                break
            elif errorStatus:
                self.output_text.insert(tk.END, f"Error: {errorStatus}\n")
                break
            else:
                for varBind in varBinds:
                    oid_str, value = varBind
                    # Decode the value properly with time tick handling
                    decoded_value = self._decode_snmp_value(value, str(oid_str))
                    self.output_text.insert(tk.END, f"{oid_str} = {decoded_value}\n")
                    self.root.update_idletasks()  # Update GUI
    
    def _snmp_get(self, ip, community, oid):
        """Perform SNMP get"""
        for (errorIndication, errorStatus, errorIndex, varBinds) in getCmd(
            SnmpEngine(),
            CommunityData(community),
            UdpTransportTarget((ip, 161), timeout=5, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity(oid))):
            
            if errorIndication:
                self.output_text.insert(tk.END, f"Error: {errorIndication}\n")
                break
            elif errorStatus:
                self.output_text.insert(tk.END, f"Error: {errorStatus}\n")
                break
            else:
                for varBind in varBinds:
                    oid_str, value = varBind
                    # Decode the value properly with time tick handling
                    decoded_value = self._decode_snmp_value(value, str(oid_str))
                    self.output_text.insert(tk.END, f"{oid_str} = {decoded_value}\n")
    
    def _test_complete(self):
        """Called when test is complete"""
        self.test_button.config(state='normal')
        self.stop_button.config(state='disabled')
        self.status_var.set("Ready")
    
    def clear_output(self):
        """Clear the output text"""
        self.output_text.delete(1.0, tk.END)
    
    def copy_results(self):
        """Copy results to clipboard"""
        results = self.output_text.get(1.0, tk.END)
        self.root.clipboard_clear()
        self.root.clipboard_append(results)
        self.status_var.set("Results copied to clipboard")
    
    def save_config(self):
        """Save current configuration"""
        config_name = tk.simpledialog.askstring("Save Configuration", "Enter a name for this configuration:")
        if not config_name:
            return
        
        config = {
            'name': config_name,
            'ip': self.ip_var.get(),
            'community': self.community_var.get(),
            'oid': self.oid_var.get(),
            'op_type': self.op_type_var.get()
        }
        
        # Load existing configs
        self.load_saved_configs()
        
        # Add or update config
        config_exists = False
        for i, existing_config in enumerate(self.custom_configs):
            if existing_config['name'] == config_name:
                self.custom_configs[i] = config
                config_exists = True
                break
        
        if not config_exists:
            self.custom_configs.append(config)
        
        # Save to file
        self.save_configs_to_file()
        self.status_var.set(f"Configuration '{config_name}' saved")
    
    def load_config(self):
        """Load a saved configuration"""
        if not self.custom_configs:
            messagebox.showinfo("No Configurations", "No saved configurations found.")
            return
        
        # Create selection dialog
        config_window = tk.Toplevel(self.root)
        config_window.title("Load Configuration")
        config_window.geometry("400x300")
        config_window.transient(self.root)
        config_window.grab_set()
        
        # Center the window
        config_window.geometry("+%d+%d" % (self.root.winfo_rootx() + 50, self.root.winfo_rooty() + 50))
        
        # Listbox for configurations
        ttk.Label(config_window, text="Select a configuration to load:", font=("Arial", 10, "bold")).pack(pady=10)
        
        list_frame = ttk.Frame(config_window)
        list_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        listbox = tk.Listbox(list_frame, height=10)
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=listbox.yview)
        listbox.configure(yscrollcommand=scrollbar.set)
        
        for config in self.custom_configs:
            listbox.insert(tk.END, f"{config['name']} - {config['oid']} ({config['op_type']})")
        
        listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Buttons
        button_frame = ttk.Frame(config_window)
        button_frame.pack(pady=10)
        
        def load_selected():
            selection = listbox.curselection()
            if selection:
                config = self.custom_configs[selection[0]]
                self.ip_var.set(config['ip'])
                self.community_var.set(config['community'])
                self.oid_var.set(config['oid'])
                self.op_type_var.set(config['op_type'])
                config_window.destroy()
                self.status_var.set(f"Configuration '{config['name']}' loaded")
        
        def delete_selected():
            selection = listbox.curselection()
            if selection:
                config_name = self.custom_configs[selection[0]]['name']
                if messagebox.askyesno("Delete Configuration", f"Are you sure you want to delete '{config_name}'?"):
                    del self.custom_configs[selection[0]]
                    self.save_configs_to_file()
                    listbox.delete(selection[0])
                    self.status_var.set(f"Configuration '{config_name}' deleted")
        
        ttk.Button(button_frame, text="Load", command=load_selected).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Delete", command=delete_selected).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Cancel", command=config_window.destroy).pack(side=tk.LEFT, padx=5)
    
    def manage_configs(self):
        """Open configuration management window"""
        manage_window = tk.Toplevel(self.root)
        manage_window.title("Manage Configurations")
        manage_window.geometry("600x400")
        manage_window.transient(self.root)
        manage_window.grab_set()
        
        # Center the window
        manage_window.geometry("+%d+%d" % (self.root.winfo_rootx() + 50, self.root.winfo_rooty() + 50))
        
        # Title
        ttk.Label(manage_window, text="Manage Saved Configurations", font=("Arial", 12, "bold")).pack(pady=10)
        
        # Treeview for configurations
        tree_frame = ttk.Frame(manage_window)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        columns = ('Name', 'IP', 'Community', 'OID', 'Type')
        tree = ttk.Treeview(tree_frame, columns=columns, show='headings', height=15)
        
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=100)
        
        # Populate tree
        for config in self.custom_configs:
            tree.insert('', tk.END, values=(
                config['name'],
                config['ip'],
                config['community'],
                config['oid'][:30] + '...' if len(config['oid']) > 30 else config['oid'],
                config['op_type'].upper()
            ))
        
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # Scrollbar for tree
        tree_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=tree_scrollbar.set)
        tree_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Buttons
        button_frame = ttk.Frame(manage_window)
        button_frame.pack(pady=10)
        
        def load_selected():
            selection = tree.selection()
            if selection:
                item = tree.item(selection[0])
                config_name = item['values'][0]
                config = next((c for c in self.custom_configs if c['name'] == config_name), None)
                if config:
                    self.ip_var.set(config['ip'])
                    self.community_var.set(config['community'])
                    self.oid_var.set(config['oid'])
                    self.op_type_var.set(config['op_type'])
                    manage_window.destroy()
                    self.status_var.set(f"Configuration '{config_name}' loaded")
        
        def delete_selected():
            selection = tree.selection()
            if selection:
                item = tree.item(selection[0])
                config_name = item['values'][0]
                if messagebox.askyesno("Delete Configuration", f"Are you sure you want to delete '{config_name}'?"):
                    self.custom_configs = [c for c in self.custom_configs if c['name'] != config_name]
                    self.save_configs_to_file()
                    tree.delete(selection[0])
                    self.status_var.set(f"Configuration '{config_name}' deleted")
        
        def export_configs():
            filename = filedialog.asksaveasfilename(
                defaultextension=".json",
                filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
                title="Export Configurations"
            )
            if filename:
                try:
                    with open(filename, 'w') as f:
                        json.dump(self.custom_configs, f, indent=2)
                    self.status_var.set(f"Configurations exported to {filename}")
                except Exception as e:
                    messagebox.showerror("Export Error", f"Failed to export: {str(e)}")
        
        def import_configs():
            filename = filedialog.askopenfilename(
                filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
                title="Import Configurations"
            )
            if filename:
                try:
                    with open(filename, 'r') as f:
                        imported_configs = json.load(f)
                    self.custom_configs.extend(imported_configs)
                    self.save_configs_to_file()
                    # Refresh tree
                    for item in tree.get_children():
                        tree.delete(item)
                    for config in self.custom_configs:
                        tree.insert('', tk.END, values=(
                            config['name'],
                            config['ip'],
                            config['community'],
                            config['oid'][:30] + '...' if len(config['oid']) > 30 else config['oid'],
                            config['op_type'].upper()
                        ))
                    self.status_var.set(f"Configurations imported from {filename}")
                except Exception as e:
                    messagebox.showerror("Import Error", f"Failed to import: {str(e)}")
        
        ttk.Button(button_frame, text="Load Selected", command=load_selected).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Delete Selected", command=delete_selected).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Export", command=export_configs).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Import", command=import_configs).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="Close", command=manage_window.destroy).pack(side=tk.LEFT, padx=5)
    
    def load_saved_configs(self):
        """Load saved configurations from file"""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r') as f:
                    self.custom_configs = json.load(f)
            else:
                self.custom_configs = []
        except Exception as e:
            print(f"Error loading configurations: {e}")
            self.custom_configs = []
    
    def save_configs_to_file(self):
        """Save configurations to file"""
        try:
            with open(self.config_file, 'w') as f:
                json.dump(self.custom_configs, f, indent=2)
        except Exception as e:
            print(f"Error saving configurations: {e}")
            messagebox.showerror("Save Error", f"Failed to save configurations: {str(e)}")

def main():
    root = tk.Tk()
    app = SNMPOIDGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()
