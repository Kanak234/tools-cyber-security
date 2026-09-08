import subprocess
import threading
import csv
import hashlib
import re
from datetime import datetime
import os

try:
    import customtkinter as ctk
    import tkinter as tk
    from tkinter import filedialog, messagebox
    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("blue")
    ctk_base = ctk.CTk
except Exception:
    ctk = None
    tk = None
    filedialog = None
    messagebox = None
    ctk_base = object


def parse_call_log_output(output):
    """Parses raw ADB call_log query output into structured call records."""
    call_data = []
    lines = output.strip().split("\n")
    for line in lines:
        if "Row:" not in line:
            continue
        ts = re.search(r"date=(\d+)", line)
        num = re.search(r"number=([^,]+)", line)
        typ = re.search(r"type=(\d+)", line)
        dur = re.search(r"duration=(\d+)", line)
        nm = re.search(r"name=([^,]+)", line)

        if ts and num:
            try:
                dt = datetime.fromtimestamp(int(ts.group(1)) / 1000).strftime("%Y-%m-%d %H:%M")
                number = num.group(1).strip()
                duration = dur.group(1).strip() if dur else "0"
                name = nm.group(1).strip() if nm and "NULL" not in nm.group(1) else "Unknown"
                raw_type = typ.group(1).strip() if typ else "0"
                type_map = {"1": "IN", "2": "OUT", "3": "MISS", "5": "REJ"}
                c_type = type_map.get(raw_type, "UNK")
                call_data.append([dt, number, c_type, duration, name])
            except Exception:
                continue
    return call_data


def parse_sms_output(output):
    """Parses raw ADB sms/inbox query output into structured SMS records."""
    sms_data = []
    lines = output.strip().split("\n")
    for line in lines:
        if "Row:" not in line:
            continue
        ts = re.search(r"date=(\d+)", line)
        addr = re.search(r"address=([^,]+)", line)
        body_match = re.search(r"body=(.*)", line)

        if ts and addr and body_match:
            try:
                dt = datetime.fromtimestamp(int(ts.group(1)) / 1000).strftime("%Y-%m-%d %H:%M")
                sender = addr.group(1).strip()
                full_msg = body_match.group(1).strip()
                sms_data.append([dt, sender, full_msg])
            except Exception:
                continue
    return sms_data


class AndroidForensicSuite(ctk_base):
    def __init__(self):
        if ctk is None:
            raise RuntimeError("customtkinter is required to initialize the GUI")
        super().__init__()

        # Window Setup
        self.title("Red Team Android Forensics Suite v2.0")
        self.geometry("1100x700")
        
        # Layout Config
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # --- Sidebar ---
        self.sidebar = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        
        self.logo_label = ctk.CTkLabel(self.sidebar, text="DEVICE\nFORENSICS", font=ctk.CTkFont(size=20, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 10))

        self.btn_connect = ctk.CTkButton(self.sidebar, text="1. Connect Device", command=self.check_connection)
        self.btn_connect.grid(row=1, column=0, padx=20, pady=10)
        
        self.btn_extract_calls = ctk.CTkButton(self.sidebar, text="2. Extract Calls", command=lambda: self.start_thread(self.extract_calls))
        self.btn_extract_calls.grid(row=2, column=0, padx=20, pady=10)

        self.btn_extract_sms = ctk.CTkButton(self.sidebar, text="3. Extract SMS", fg_color="#db3e3e", hover_color="#a32a2a", command=lambda: self.start_thread(self.extract_sms))
        self.btn_extract_sms.grid(row=3, column=0, padx=20, pady=10)

        self.btn_export = ctk.CTkButton(self.sidebar, text="4. Export Report", fg_color="green", hover_color="darkgreen", command=self.export_report)
        self.btn_export.grid(row=4, column=0, padx=20, pady=10)

        # Device Info Box
        self.info_box = ctk.CTkTextbox(self.sidebar, height=150, text_color="#00ff00")
        self.info_box.grid(row=5, column=0, padx=10, pady=20, sticky="ew")
        self.info_box.insert("0.0", "Status: Disconnected\nWaiting for ADB...")

        # --- Main Content Area ---
        self.tabview = ctk.CTkTabview(self, width=850)
        self.tabview.grid(row=0, column=1, padx=(20, 20), pady=(20, 20), sticky="nsew")
        
        self.tab_calls = self.tabview.add("Call Logs")
        self.tab_sms = self.tabview.add("SMS Messages")
        self.tab_logs = self.tabview.add("System Logs")

        # Call Log Text Area
        self.text_calls = ctk.CTkTextbox(self.tab_calls, font=("Consolas", 12))
        self.text_calls.pack(fill="both", expand=True, padx=10, pady=10)
        
        # SMS Text Area
        self.text_sms = ctk.CTkTextbox(self.tab_sms, font=("Consolas", 12))
        self.text_sms.pack(fill="both", expand=True, padx=10, pady=10)

        # Console/Log Area
        self.text_syslog = ctk.CTkTextbox(self.tab_logs, font=("Consolas", 11))
        self.text_syslog.pack(fill="both", expand=True, padx=10, pady=10)

        # Data Storage
        self.call_data = []
        self.sms_data = []

    def log_msg(self, msg):
        """Helper to write to the System Log tab"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.text_syslog.insert("end", f"[{timestamp}] {msg}\n")
        self.text_syslog.see("end")

    def start_thread(self, target_func):
        """Runs heavy ADB tasks in background to keep UI smooth"""
        threading.Thread(target=target_func, daemon=True).start()

    def check_connection(self):
        self.log_msg("Checking ADB connection...")
        try:
            # Get Device Model
            model = subprocess.check_output(["adb", "shell", "getprop", "ro.product.model"]).decode().strip()
            # Get Android Version
            version = subprocess.check_output(["adb", "shell", "getprop", "ro.build.version.release"]).decode().strip()
            # Get Battery Level
            battery_dump = subprocess.check_output(["adb", "shell", "dumpsys", "battery"]).decode()
            level = re.search(r"level: (\d+)", battery_dump)
            bat_level = level.group(1) if level else "??"

            info = f"CONNECTED\nModel: {model}\nAndroid: {version}\nBattery: {bat_level}%"
            self.info_box.delete("0.0", "end")
            self.info_box.insert("0.0", info)
            self.log_msg(f"Device recognized: {model}")
            
        except Exception as e:
            self.info_box.delete("0.0", "end")
            self.info_box.insert("0.0", "Status: ERROR\nCheck USB Debugging")
            self.log_msg(f"Connection Error: {e}")
            messagebox.showerror("Connection Error", "Device not found. Ensure USB Debugging is ON.")

    def extract_calls(self):
        self.log_msg("Starting Call Log Extraction...")
        self.call_data = []
        try:
            # ADB Query for Calls
            cmd = [
                "adb", "shell", "content", "query", "--uri", "content://call_log/calls", 
                "--projection", "date:number:type:duration:name"
            ]
            output = subprocess.check_output(cmd).decode("utf-8", errors="ignore")
            self.call_data = parse_call_log_output(output)
            
            display_text = f"{'DATE':<20} | {'NUMBER':<15} | {'TYPE':<10} | {'DUR(s)':<6} | {'NAME'}\n"
            display_text += "-" * 80 + "\n"
            for row in self.call_data:
                display_text += f"{row[0]:<20} | {row[1]:<15} | {row[2]:<10} | {row[3]:<6} | {row[4]}\n"

            self.text_calls.delete("0.0", "end")
            self.text_calls.insert("0.0", display_text)
            self.log_msg(f"Successfully extracted {len(self.call_data)} call records.")

        except Exception as e:
            self.log_msg(f"Call Extraction Failed: {e}")

    def extract_sms(self):
        self.log_msg("Starting SMS Extraction (Inbox)...")
        self.sms_data = []
        try:
            # ADB Query for SMS
            cmd = [
                "adb", "shell", "content", "query", "--uri", "content://sms/inbox", 
                "--projection", "date:address:body"
            ]
            output = subprocess.check_output(cmd).decode("utf-8", errors="ignore")
            self.sms_data = parse_sms_output(output)
            
            display_text = ""
            for row in self.sms_data:
                display_text += f"[{row[0]}] From: {row[1]}\nMsg: {row[2]}\n" + "-" * 50 + "\n"

            self.text_sms.delete("0.0", "end")
            self.text_sms.insert("0.0", display_text)
            self.log_msg(f"Successfully extracted {len(self.sms_data)} SMS messages.")

        except Exception as e:
            self.log_msg(f"SMS Extraction Failed: {e}")

    def export_report(self):
        if not self.call_data and not self.sms_data:
            messagebox.showwarning("No Data", "Extract data before exporting.")
            return

        folder = filedialog.askdirectory()
        if not folder: return

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # 1. Save CSVs
        call_file = f"{folder}/forensic_calls_{timestamp}.csv"
        sms_file = f"{folder}/forensic_sms_{timestamp}.csv"
        
        try:
            # Write Calls
            with open(call_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Date", "Number", "Type", "Duration", "Name"])
                writer.writerows(self.call_data)

            # Write SMS
            with open(sms_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Date", "Sender", "Message"])
                writer.writerows(self.sms_data)

            # 2. Generate Forensic Hash (Integrity Check)
            # We read the files back to calculate SHA256
            report_info = f"Forensic Report Generated: {datetime.now()}\n\n"
            
            for fname in [call_file, sms_file]:
                if os.path.exists(fname):
                    with open(fname, "rb") as f:
                        file_hash = hashlib.sha256(f.read()).hexdigest()
                    report_info += f"File: {os.path.basename(fname)}\nSHA256: {file_hash}\n\n"

            hash_file = f"{folder}/integrity_hashes_{timestamp}.txt"
            with open(hash_file, "w") as f:
                f.write(report_info)

            self.log_msg("Report Exported Successfully with Hashes.")
            messagebox.showinfo("Success", f"Forensic Report Saved to:\n{folder}")

        except Exception as e:
            self.log_msg(f"Export Failed: {e}")

def main():
    if ctk is None:
        print("customtkinter is not installed or display is unavailable.")
        return
    app = AndroidForensicSuite()
    app.mainloop()

if __name__ == "__main__":
    main()