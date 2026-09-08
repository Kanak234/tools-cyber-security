"""
OpenWrt Router Control Center
- Modern GUI using CustomTkinter.
- Controls Wi-Fi state via SSH (Safe: Requires Admin Credentials).
- Non-blocking threaded operations with a live console log.
- Scans local environment to verify network presence.
"""

import subprocess
import threading
import time
import datetime

try:
    import customtkinter as ctk  # pip install customtkinter
    ctk.set_appearance_mode("Dark")  # Modes: "System" (standard), "Dark", "Light"
    ctk.set_default_color_theme("blue")  # Themes: "blue", "green", "dark-blue"
    ctk_base = ctk.CTk
except Exception:
    ctk = None
    ctk_base = object

try:
    import paramiko              # pip install paramiko
except ImportError:
    paramiko = None

try:
    from tkinter import messagebox
except ImportError:
    messagebox = None

# ----------------- Configuration & Constants -----------------

DEFAULT_ROUTER_IP = "192.168.1.1"
DEFAULT_USER = "root"


def parse_nmcli_output(output):
    """Parses nmcli dev wifi tabular/colon-delimited output into list of SSID and signal strings."""
    networks = []
    seen_ssids = set()
    for line in output.splitlines():
        parts = line.split(":")
        if len(parts) >= 2:
            ssid = parts[0].strip()
            signal = parts[1].strip()
            if ssid and ssid not in seen_ssids:
                networks.append(f"{ssid} ({signal}%)")
                seen_ssids.add(ssid)
    return networks


class RouterController:
    """
    Handles the backend logic: SSH connections and Network Scanning.
    """
    def __init__(self, log_callback):
        self.log = log_callback
        self.ssh_client = None

    def scan_wifi(self):
        """Scans for networks using nmcli."""
        self.log("Scanning local networks via nmcli...")
        try:
            # Run nmcli to get SSIDs
            cmd = ["nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY,BSSID", "dev", "wifi"]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            
            if proc.returncode != 0:
                self.log(f"Error: nmcli returned {proc.returncode}")
                return []

            networks = parse_nmcli_output(proc.stdout)
            self.log(f"Scan complete. Found {len(networks)} unique networks.")
            return networks
        except FileNotFoundError:
            self.log("Error: 'nmcli' not found. Is NetworkManager installed?")
            return []
        except Exception as e:
            self.log(f"Scan Exception: {str(e)}")
            return []

    def test_connection(self, ip, user, password):
        """Verifies SSH credentials without running commands."""
        if paramiko is None:
            self.log("Error: paramiko is not installed.")
            return False
        self.log(f"Testing connection to {user}@{ip}...")
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(ip, username=user, password=password, timeout=5)
            self.log("Success: SSH Connection established.")
            client.close()
            return True
        except Exception as e:
            self.log(f"Connection Failed: {e}")
            return False

    def execute_command(self, ip, user, password, command):
        """Executes a command on the router via SSH."""
        if paramiko is None:
            self.log("Error: paramiko is not installed.")
            return False
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            self.log(f"SSH Executing: {command}")
            client.connect(ip, username=user, password=password, timeout=10)
            stdin, stdout, stderr = client.exec_command(command)
            
            # Wait for command to finish and get exit status
            exit_status = stdout.channel.recv_exit_status()
            output = stdout.read().decode().strip()
            error = stderr.read().decode().strip()
            
            client.close()
            
            if exit_status == 0:
                self.log(f"Command Success.")
                if output: self.log(f"Output: {output}")
                return True
            else:
                self.log(f"Command Error (Code {exit_status}): {error}")
                return False
        except Exception as e:
            self.log(f"SSH Execution Failed: {e}")
            return False

class App(ctk_base):
    def __init__(self):
        if ctk is None:
            raise RuntimeError("customtkinter is required to initialize GUI")
        super().__init__()

        # Window Setup
        self.title("OpenWrt Control Center")
        self.geometry("900x650")
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Backend
        self.backend = RouterController(self.log_message)
        self.is_paused = False

        self._setup_ui()

    def _setup_ui(self):
        # --- Sidebar (Inputs) ---
        self.sidebar = ctk.CTkFrame(self, width=250, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_rowconfigure(8, weight=1)

        self.logo_label = ctk.CTkLabel(self.sidebar, text="ROUTER ADMIN", font=ctk.CTkFont(size=20, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(20, 10))

        # Inputs
        self.entry_ip = ctk.CTkEntry(self.sidebar, placeholder_text="Router IP")
        self.entry_ip.insert(0, DEFAULT_ROUTER_IP)
        self.entry_ip.grid(row=1, column=0, padx=20, pady=10)

        self.entry_user = ctk.CTkEntry(self.sidebar, placeholder_text="Username")
        self.entry_user.insert(0, DEFAULT_USER)
        self.entry_user.grid(row=2, column=0, padx=20, pady=10)

        self.entry_pass = ctk.CTkEntry(self.sidebar, placeholder_text="Password", show="*")
        self.entry_pass.grid(row=3, column=0, padx=20, pady=10)

        self.btn_test = ctk.CTkButton(self.sidebar, text="Test Connection", command=self.action_test_connection, fg_color="#2B2B2B", border_width=1, border_color="#555")
        self.btn_test.grid(row=4, column=0, padx=20, pady=10)

        ctk.CTkLabel(self.sidebar, text="Target SSID (Safety Check):", anchor="w").grid(row=5, column=0, padx=20, pady=(20, 0), sticky="w")
        self.entry_ssid = ctk.CTkEntry(self.sidebar, placeholder_text="MyHomeNetwork")
        self.entry_ssid.grid(row=6, column=0, padx=20, pady=5)

        # --- Main Area ---
        self.main_frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.main_frame.grid(row=0, column=1, sticky="nsew", padx=20, pady=20)
        self.main_frame.grid_rowconfigure(2, weight=1)
        self.main_frame.grid_columnconfigure(0, weight=1)

        # Top Bar: Scan
        self.scan_frame = ctk.CTkFrame(self.main_frame)
        self.scan_frame.grid(row=0, column=0, sticky="ew", pady=(0, 20))
        
        self.btn_scan = ctk.CTkButton(self.scan_frame, text="Scan Local Networks", command=self.action_scan)
        self.btn_scan.pack(side="left", padx=10, pady=10)
        
        self.lbl_scan_status = ctk.CTkLabel(self.scan_frame, text="Ready to scan.")
        self.lbl_scan_status.pack(side="left", padx=10)

        # Network List Dropdown
        self.network_option_menu = ctk.CTkOptionMenu(self.scan_frame, values=["Perform Scan First"])
        self.network_option_menu.pack(side="right", padx=10, pady=10)

        # Control Dashboard
        self.control_frame = ctk.CTkFrame(self.main_frame)
        self.control_frame.grid(row=1, column=0, sticky="ew", pady=(0, 20))

        self.lbl_timer = ctk.CTkLabel(self.control_frame, text="Duration (mins):")
        self.lbl_timer.pack(side="left", padx=20, pady=20)
        
        self.slider_duration = ctk.CTkSlider(self.control_frame, from_=1, to=60, number_of_steps=59)
        self.slider_duration.set(10)
        self.slider_duration.pack(side="left", padx=10, fill="x", expand=True)
        
        self.lbl_duration_val = ctk.CTkLabel(self.control_frame, text="10 mins")
        self.lbl_duration_val.pack(side="left", padx=10)
        
        # Update label on slider drag
        self.slider_duration.configure(command=lambda val: self.lbl_duration_val.configure(text=f"{int(val)} mins"))

        self.btn_pause = ctk.CTkButton(self.control_frame, text="PAUSE INTERNET", 
                                       command=self.action_start_pause,
                                       fg_color="#C0392B", hover_color="#E74C3C", 
                                       font=ctk.CTkFont(size=15, weight="bold"))
        self.btn_pause.pack(side="right", padx=20, pady=20)

        self.btn_resume = ctk.CTkButton(self.control_frame, text="RESUME NOW", 
                                        command=self.action_resume_now,
                                        state="disabled", fg_color="#27AE60", hover_color="#2ECC71")
        self.btn_resume.pack(side="right", padx=5, pady=20)

        # Console Log
        self.log_box = ctk.CTkTextbox(self.main_frame, font=("Consolas", 12))
        self.log_box.grid(row=2, column=0, sticky="nsew")
        self.log_box.insert("0.0", "--- System Ready ---\n")
        self.log_box.configure(state="disabled")

    # ----------------- Logic & Threading -----------------

    def log_message(self, message):
        """Thread-safe logging to the GUI console."""
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        full_msg = f"[{timestamp}] {message}\n"
        
        def _update():
            self.log_box.configure(state="normal")
            self.log_box.insert("end", full_msg)
            self.log_box.see("end")
            self.log_box.configure(state="disabled")
            
        self.after(0, _update)

    def action_test_connection(self):
        threading.Thread(target=self._thread_test_conn, daemon=True).start()

    def _thread_test_conn(self):
        ip = self.entry_ip.get()
        user = self.entry_user.get()
        pwd = self.entry_pass.get()
        self.backend.test_connection(ip, user, pwd)

    def action_scan(self):
        self.lbl_scan_status.configure(text="Scanning...")
        threading.Thread(target=self._thread_scan, daemon=True).start()

    def _thread_scan(self):
        networks = self.backend.scan_wifi()
        
        def _update_ui():
            if networks:
                self.network_option_menu.configure(values=networks)
                self.network_option_menu.set(networks[0])
                self.lbl_scan_status.configure(text=f"Found {len(networks)} networks")
            else:
                self.network_option_menu.configure(values=["No Networks Found"])
                self.lbl_scan_status.configure(text="Scan failed or empty")
        
        self.after(0, _update_ui)

    def action_start_pause(self):
        # Safety Checks
        target_ssid = self.entry_ssid.get().strip()
        selected_scan = self.network_option_menu.get()
        
        if not target_ssid:
            messagebox.showwarning("Safety Check", "Please enter your 'Owned SSID' to confirm identity.")
            return

        if target_ssid not in selected_scan:
            resp = messagebox.askyesno("Mismatch Warning", 
                                       f"The scanned network '{selected_scan}' does not match your target '{target_ssid}'.\n\n"
                                       "Are you sure you are targeting the correct router?")
            if not resp: return

        duration = int(self.slider_duration.get())
        
        # Disable UI
        self.btn_pause.configure(state="disabled", text="Processing...")
        self.btn_resume.configure(state="normal")
        
        threading.Thread(target=self._thread_pause_logic, args=(duration,), daemon=True).start()

    def _thread_pause_logic(self, duration):
        ip = self.entry_ip.get()
        user = self.entry_user.get()
        pwd = self.entry_pass.get()

        self.log_message("Sending 'wifi down' command...")
        success = self.backend.execute_command(ip, user, pwd, "wifi down")
        
        if success:
            self.is_paused = True
            self.log_message(f"Wi-Fi Disabled. Timer started for {duration} minutes.")
            
            # Timer Loop
            remaining = duration * 60
            while remaining > 0 and self.is_paused:
                time.sleep(1)
                remaining -= 1
                if remaining % 60 == 0:
                    self.log_message(f"Time remaining: {remaining//60} mins")

            # If we exited loop naturally (timer end) or manually (is_paused flag)
            if self.is_paused: # If natural end, we still need to resume
                self.log_message("Timer finished. Re-enabling Wi-Fi...")
                self._thread_resume_logic(ip, user, pwd)
            else:
                self.log_message("Pause cancelled manually.")
        else:
            self.log_message("Failed to execute pause command.")
            self.after(0, lambda: self.btn_pause.configure(state="normal", text="PAUSE INTERNET"))

    def action_resume_now(self):
        self.is_paused = False # Breaks the timer loop
        self.btn_resume.configure(state="disabled")
        threading.Thread(target=self._manual_resume_wrapper, daemon=True).start()

    def _manual_resume_wrapper(self):
        ip = self.entry_ip.get()
        user = self.entry_user.get()
        pwd = self.entry_pass.get()
        self._thread_resume_logic(ip, user, pwd)

    def _thread_resume_logic(self, ip, user, pwd):
        self.log_message("Sending 'wifi up' command...")
        success = self.backend.execute_command(ip, user, pwd, "wifi up")
        
        def _reset_ui():
            self.btn_pause.configure(state="normal", text="PAUSE INTERNET")
            self.btn_resume.configure(state="disabled")
            
        self.after(0, _reset_ui)
        if success:
            self.log_message("Wi-Fi Re-enabled successfully.")
        else:
            self.log_message("CRITICAL: Failed to re-enable Wi-Fi. Check router manually.")

def main():
    if ctk is None:
        print("customtkinter is not installed or display is unavailable.")
        return
    app = App()
    app.mainloop()

if __name__ == "__main__":
    main()