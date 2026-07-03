#!/usr/bin/env python3
"""
CSV Diff GUI Tool
A simple GUI tool to compare two CSV files and highlight differences
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import pandas as pd
import os
import sys
from datetime import datetime
import csv

class CSVDiffGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("CSV Diff Tool")
        self.root.geometry("1000x700")
        
        # Variables
        self.file1_path = tk.StringVar()
        self.file2_path = tk.StringVar()
        self.df1 = None
        self.df2 = None
        
        # Pagination variables
        self.differences_data = []
        self.current_page = 0
        self.items_per_page = 50
        self.total_pages = 0
        
        self.setup_ui()
        
    def setup_ui(self):
        # Main frame
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=1)
        
        # Title
        title_label = ttk.Label(main_frame, text="CSV Diff Tool", font=("Arial", 16, "bold"))
        title_label.grid(row=0, column=0, columnspan=3, pady=(0, 20))
        
        # File selection frame
        file_frame = ttk.LabelFrame(main_frame, text="File Selection", padding="10")
        file_frame.grid(row=1, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(0, 10))
        file_frame.columnconfigure(1, weight=1)
        
        # File 1
        ttk.Label(file_frame, text="File 1:").grid(row=0, column=0, sticky=tk.W, padx=(0, 5))
        ttk.Entry(file_frame, textvariable=self.file1_path, width=60).grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(0, 5))
        ttk.Button(file_frame, text="Browse", command=self.browse_file1).grid(row=0, column=2)
        
        # File 2
        ttk.Label(file_frame, text="File 2:").grid(row=1, column=0, sticky=tk.W, padx=(0, 5), pady=(5, 0))
        ttk.Entry(file_frame, textvariable=self.file2_path, width=60).grid(row=1, column=1, sticky=(tk.W, tk.E), padx=(0, 5), pady=(5, 0))
        ttk.Button(file_frame, text="Browse", command=self.browse_file2).grid(row=1, column=2, pady=(5, 0))
        
        # Options frame
        options_frame = ttk.LabelFrame(main_frame, text="Comparison Options", padding="10")
        options_frame.grid(row=2, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(0, 10))
        
        # Key column selection
        ttk.Label(options_frame, text="Key Column:").grid(row=0, column=0, sticky=tk.W, padx=(0, 5))
        self.key_column = ttk.Combobox(options_frame, width=20, state="readonly")
        self.key_column.grid(row=0, column=1, sticky=tk.W, padx=(0, 20))
        
        # Case sensitive option
        self.case_sensitive = tk.BooleanVar(value=False)
        ttk.Checkbutton(options_frame, text="Case Sensitive", variable=self.case_sensitive).grid(row=0, column=2, sticky=tk.W)
        
        # Compare button
        ttk.Button(options_frame, text="Compare Files", command=self.compare_files).grid(row=0, column=3, padx=(20, 0))
        
        # Pagination controls frame
        pagination_frame = ttk.Frame(main_frame)
        pagination_frame.grid(row=3, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(0, 5))
        pagination_frame.columnconfigure(1, weight=1)
        
        # Pagination buttons
        self.prev_button = ttk.Button(pagination_frame, text="◀ Previous", command=self.prev_page, state="disabled")
        self.prev_button.grid(row=0, column=0, padx=(0, 10))
        
        self.page_label = ttk.Label(pagination_frame, text="Page 1 of 1")
        self.page_label.grid(row=0, column=1)
        
        self.next_button = ttk.Button(pagination_frame, text="Next ▶", command=self.next_page, state="disabled")
        self.next_button.grid(row=0, column=2, padx=(10, 0))
        
        # Items per page selection
        ttk.Label(pagination_frame, text="Items per page:").grid(row=0, column=3, padx=(20, 5))
        self.items_per_page_var = tk.StringVar(value="50")
        items_combo = ttk.Combobox(pagination_frame, textvariable=self.items_per_page_var, 
                                 values=["25", "50", "100", "200"], width=10, state="readonly")
        items_combo.grid(row=0, column=4, padx=(0, 10))
        items_combo.bind("<<ComboboxSelected>>", self.on_items_per_page_change)
        
        # Results frame
        results_frame = ttk.LabelFrame(main_frame, text="Comparison Results", padding="10")
        results_frame.grid(row=4, column=0, columnspan=3, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)
        
        # Results text area
        self.results_text = scrolledtext.ScrolledText(results_frame, height=20, width=100, wrap=tk.WORD)
        self.results_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights for main frame
        main_frame.rowconfigure(4, weight=1)
        
        # Status bar
        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(main_frame, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W)
        status_bar.grid(row=5, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=(10, 0))
        
    def browse_file1(self):
        filename = filedialog.askopenfilename(
            title="Select First CSV File",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
        )
        if filename:
            self.file1_path.set(filename)
            self.load_file_info(filename, 1)
            
    def browse_file2(self):
        filename = filedialog.askopenfilename(
            title="Select Second CSV File",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
        )
        if filename:
            self.file2_path.set(filename)
            self.load_file_info(filename, 2)
            
    def load_file_info(self, filename, file_num):
        try:
            # Load CSV to get column names
            df = pd.read_csv(filename)
            columns = list(df.columns)
            
            # Update key column combobox if it's empty or if this is file 1
            if not self.key_column.get() or file_num == 1:
                self.key_column['values'] = columns
                if columns:
                    # Try to select a common key column
                    common_keys = ['Switch IP', 'IP Address', 'Port', 'MAC Address', 'Hostname']
                    for key in common_keys:
                        if key in columns:
                            self.key_column.set(key)
                            break
                    else:
                        self.key_column.set(columns[0])
            
            self.status_var.set(f"File {file_num} loaded: {len(df)} rows, {len(columns)} columns")
            
        except Exception as e:
            messagebox.showerror("Error", f"Error loading file {file_num}:\n{str(e)}")
            self.status_var.set(f"Error loading file {file_num}")
            
    def on_items_per_page_change(self, event=None):
        """Handle items per page change"""
        try:
            self.items_per_page = int(self.items_per_page_var.get())
            if hasattr(self, 'differences_data') and self.differences_data:
                self.total_pages = (len(self.differences_data) + self.items_per_page - 1) // self.items_per_page
                self.current_page = min(self.current_page, self.total_pages - 1) if self.total_pages > 0 else 0
                self.update_pagination_controls()
                self.display_current_page()
        except ValueError:
            pass
            
    def prev_page(self):
        """Go to previous page"""
        if self.current_page > 0:
            self.current_page -= 1
            self.update_pagination_controls()
            self.display_current_page()
            
    def next_page(self):
        """Go to next page"""
        if self.current_page < self.total_pages - 1:
            self.current_page += 1
            self.update_pagination_controls()
            self.display_current_page()
            
    def update_pagination_controls(self):
        """Update pagination button states and labels"""
        self.page_label.config(text=f"Page {self.current_page + 1} of {self.total_pages}")
        
        if self.total_pages <= 1:
            self.prev_button.config(state="disabled")
            self.next_button.config(state="disabled")
        else:
            self.prev_button.config(state="normal" if self.current_page > 0 else "disabled")
            self.next_button.config(state="normal" if self.current_page < self.total_pages - 1 else "disabled")
            
    def display_current_page(self):
        """Display the current page of differences"""
        if not self.differences_data:
            return
            
        start_idx = self.current_page * self.items_per_page
        end_idx = min(start_idx + self.items_per_page, len(self.differences_data))
        
        page_data = self.differences_data[start_idx:end_idx]
        
        # Display the page
        self.results_text.delete(1.0, tk.END)
        self.results_text.insert(1.0, "\n".join(page_data))
        
    def compare_files(self):
        if not self.file1_path.get() or not self.file2_path.get():
            messagebox.showwarning("Warning", "Please select both files to compare")
            return
            
        if not self.key_column.get():
            messagebox.showwarning("Warning", "Please select a key column")
            return
            
        try:
            self.status_var.set("Comparing files...")
            self.root.update()
            
            # Load CSV files
            self.df1 = pd.read_csv(self.file1_path.get())
            self.df2 = pd.read_csv(self.file2_path.get())
            
            # Get key column
            key_col = self.key_column.get()
            
            # Check if key column exists in both files
            if key_col not in self.df1.columns:
                messagebox.showerror("Error", f"Key column '{key_col}' not found in File 1")
                return
            if key_col not in self.df2.columns:
                messagebox.showerror("Error", f"Key column '{key_col}' not found in File 2")
                return
            
            # Generate comparison report
            report_data = self.generate_comparison_report(self.df1, self.df2, key_col)
            
            # Store all differences for pagination
            self.differences_data = report_data
            self.total_pages = (len(self.differences_data) + self.items_per_page - 1) // self.items_per_page
            self.current_page = 0
            
            # Update pagination controls
            self.update_pagination_controls()
            
            # Display first page
            self.display_current_page()
            
            self.status_var.set(f"Comparison completed - {len(self.differences_data)} lines, {self.total_pages} pages")
            
        except Exception as e:
            messagebox.showerror("Error", f"Error comparing files:\n{str(e)}")
            self.status_var.set("Error during comparison")
            
    def generate_comparison_report(self, df1, df2, key_col):
        report = []
        report.append("=" * 80)
        report.append("CSV COMPARISON REPORT")
        report.append("=" * 80)
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Key Column: {key_col}")
        report.append(f"Case Sensitive: {self.case_sensitive.get()}")
        report.append("")
        
        # Basic statistics
        report.append("FILE STATISTICS:")
        report.append("-" * 40)
        report.append(f"File 1: {len(df1)} rows, {len(df1.columns)} columns")
        report.append(f"File 2: {len(df2)} rows, {len(df2.columns)} columns")
        report.append("")
        
        # Column comparison
        cols1 = set(df1.columns)
        cols2 = set(df2.columns)
        common_cols = cols1.intersection(cols2)
        only_in_1 = cols1 - cols2
        only_in_2 = cols2 - cols1
        
        report.append("COLUMN COMPARISON:")
        report.append("-" * 40)
        report.append(f"Common columns: {len(common_cols)}")
        if common_cols:
            report.append(f"  {', '.join(sorted(common_cols))}")
        report.append("")
        
        if only_in_1:
            report.append(f"Only in File 1 ({len(only_in_1)}):")
            for col in sorted(only_in_1):
                report.append(f"  - {col}")
            report.append("")
            
        if only_in_2:
            report.append(f"Only in File 2 ({len(only_in_2)}):")
            for col in sorted(only_in_2):
                report.append(f"  - {col}")
            report.append("")
        
        # Row comparison
        if key_col in common_cols:
            # Prepare data for comparison
            df1_clean = df1.copy()
            df2_clean = df2.copy()
            
            # Handle case sensitivity
            if not self.case_sensitive.get():
                df1_clean[key_col] = df1_clean[key_col].astype(str).str.lower()
                df2_clean[key_col] = df2_clean[key_col].astype(str).str.lower()
            
            # Get unique keys
            keys1 = set(df1_clean[key_col].dropna())
            keys2 = set(df2_clean[key_col].dropna())
            
            common_keys = keys1.intersection(keys2)
            only_in_1_keys = keys1 - keys2
            only_in_2_keys = keys2 - keys1
            
            report.append("ROW COMPARISON:")
            report.append("-" * 40)
            report.append(f"Common keys: {len(common_keys)}")
            report.append(f"Only in File 1: {len(only_in_1_keys)}")
            report.append(f"Only in File 2: {len(only_in_2_keys)}")
            report.append("")
            
            # Show keys only in file 1
            if only_in_1_keys:
                report.append(f"KEYS ONLY IN FILE 1 ({len(only_in_1_keys)}):")
                for key in sorted(list(only_in_1_keys)[:20]):  # Limit to first 20
                    report.append(f"  - {key}")
                if len(only_in_1_keys) > 20:
                    report.append(f"  ... and {len(only_in_1_keys) - 20} more")
                report.append("")
            
            # Show keys only in file 2
            if only_in_2_keys:
                report.append(f"KEYS ONLY IN FILE 2 ({len(only_in_2_keys)}):")
                for key in sorted(list(only_in_2_keys)[:20]):  # Limit to first 20
                    report.append(f"  - {key}")
                if len(only_in_2_keys) > 20:
                    report.append(f"  ... and {len(only_in_2_keys) - 20} more")
                report.append("")
            
            # Compare common rows
            if common_keys and common_cols:
                report.append("DETAILED DIFFERENCES IN COMMON ROWS:")
                report.append("-" * 40)
                
                differences_found = False
                diff_count = 0
                
                for key in sorted(list(common_keys)):  # Process all common keys
                    # Get rows for this key
                    row1 = df1_clean[df1_clean[key_col] == key].iloc[0] if len(df1_clean[df1_clean[key_col] == key]) > 0 else None
                    row2 = df2_clean[df2_clean[key_col] == key].iloc[0] if len(df2_clean[df2_clean[key_col] == key]) > 0 else None
                    
                    if row1 is not None and row2 is not None:
                        # Compare values in common columns
                        row_diffs = []
                        for col in common_cols:
                            val1 = str(row1[col]) if pd.notna(row1[col]) else ""
                            val2 = str(row2[col]) if pd.notna(row2[col]) else ""
                            
                            if val1 != val2:
                                row_diffs.append(f"    {col}: '{val1}' → '{val2}'")
                        
                        if row_diffs:
                            if not differences_found:
                                differences_found = True
                            diff_count += 1
                            report.append(f"Key: {key}")
                            for diff in row_diffs:
                                report.append(diff)
                            report.append("")
                
                if not differences_found:
                    report.append("No differences found in common rows.")
                else:
                    report.append(f"Found differences in {diff_count} common rows.")
                report.append("")
        
        # Summary
        report.append("SUMMARY:")
        report.append("-" * 40)
        if len(df1) == len(df2) and len(common_cols) == len(cols1) == len(cols2):
            if only_in_1_keys or only_in_2_keys:
                report.append("Files have same structure but different data.")
            else:
                report.append("Files appear to be identical.")
        else:
            report.append("Files have different structure or data.")
        
        return report

def main():
    root = tk.Tk()
    app = CSVDiffGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()
