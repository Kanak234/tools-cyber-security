# link_inspector_pro.py
"""
Link Inspector PRO - Advanced GUI Version
-----------------------------------------
A powerful URL analysis tool for security researchers and developers.

Features:
 - Security Risk Scoring (SSL, Headers, Redirects).
 - Geo-Location & ISP Lookup.
 - Modern Dark Theme UI.
 - Heuristic URL Analysis.
 - Detailed DNS, WHOIS, and Wayback Machine data.
 - threaded execution with progress indication.
"""

import threading
import json
import socket
import ssl
import datetime
import time
import re
import ipaddress
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    requests = None

try:
    import tldextract
except ImportError:
    tldextract = None

try:
    import whois
except ImportError:
    whois = None

try:
    import dns.resolver
except ImportError:
    dns = None

try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    from tkinter.scrolledtext import ScrolledText
    import queue
except ImportError:
    tk = None
    ttk = None
    filedialog = None
    messagebox = None
    ScrolledText = None
    import queue


# Configuration
REQUEST_TIMEOUT = 10
USER_AGENT = "LinkInspector-PRO/2.0 (Security Research)"

# --- THEME COLORS ---
COLOR_BG = "#1e1e1e"
COLOR_FG = "#d4d4d4"
COLOR_ACCENT = "#007acc"
COLOR_SUCCESS = "#4ec9b0"
COLOR_WARNING = "#ce9178"
COLOR_ERROR = "#f44747"
COLOR_PANEL = "#252526"

# ---------- ANALYZER ENGINE ----------

class LinkAnalyzer:
    def __init__(self, url):
        self.url = url
        self.domain = ""
        self.host = ""
        self.report = {}

    def run(self):
        """Orchestrates the full inspection."""
        self.report["timestamp"] = datetime.datetime.now().isoformat()
        self.report["queried_url"] = self.url
        
        # 1. Basic Parsing
        try:
            parsed = urlparse(self.url)
            self.host = parsed.hostname
            if not self.host:
                # Handle case where user didn't put http://
                parsed = urlparse("http://" + self.url)
                self.host = parsed.hostname
                self.url = parsed.geturl()
            
            if tldextract is not None:
                te = tldextract.extract(self.host)
                self.domain = f"{te.domain}.{te.suffix}" if te.suffix else te.domain
            else:
                parts = (self.host or "").split(".")
                self.domain = ".".join(parts[-2:]) if len(parts) >= 2 else (self.host or "")
            self.report["target"] = {"host": self.host, "registered_domain": self.domain}
        except Exception as e:
            return {"fatal_error": f"URL Parse Error: {str(e)}"}

        # 2. Parallel Execution Steps (Conceptually sequential here for safety)
        self.report["http"] = self._fetch_http()
        self.report["heuristics"] = self._analyze_heuristics()
        
        # Only continue with DNS/Network if we have a host
        if self.host:
            self.report["network"] = self._analyze_network()
            self.report["ssl"] = self._get_ssl_info()
            self.report["whois"] = self._do_whois()
            self.report["wayback"] = self._check_wayback()
        
        # 3. Parse HTML content if available
        if self.report["http"].get("body"):
            self.report["content"] = self._parse_html(self.report["http"]["body"])
        else:
            self.report["content"] = {}

        # 4. Final Risk Assessment
        self.report["risk_assessment"] = self._calculate_risk()
        
        return self.report

    def _fetch_http(self):
        """Fetches HTTP headers, redirects, and body."""
        if requests is None:
            return {"error": "requests library is not installed"}
        try:
            session = requests.Session()
            start = time.time()
            resp = session.get(
                self.url, 
                timeout=REQUEST_TIMEOUT, 
                headers={"User-Agent": USER_AGENT},
                verify=False # We want to inspect even if SSL is broken
            )
            end = time.time()

            chain = []
            for r in resp.history:
                chain.append({
                    "status": r.status_code,
                    "url": r.url,
                    "server": r.headers.get("Server", "Unknown")
                })

            # Security Headers Check
            sec_headers = {
                "Strict-Transport-Security": resp.headers.get("Strict-Transport-Security", "MISSING"),
                "Content-Security-Policy": resp.headers.get("Content-Security-Policy", "MISSING"),
                "X-Frame-Options": resp.headers.get("X-Frame-Options", "MISSING"),
                "X-Content-Type-Options": resp.headers.get("X-Content-Type-Options", "MISSING"),
                "Referrer-Policy": resp.headers.get("Referrer-Policy", "MISSING")
            }

            return {
                "status_code": resp.status_code,
                "final_url": resp.url,
                "latency_ms": round((end - start) * 1000, 2),
                "redirects": chain,
                "headers": dict(resp.headers),
                "security_headers": sec_headers,
                "body": resp.text,
                "is_secure": resp.url.startswith("https")
            }
        except Exception as e:
            return {"error": str(e)}

    def _analyze_network(self):
        """DNS, IP, and GeoIP."""
        data = {"dns": {}, "ip_info": []}
        
        # DNS
        if dns is not None and hasattr(dns, "resolver"):
            for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
                try:
                    answers = dns.resolver.resolve(self.host, rtype, lifetime=5)
                    data["dns"][rtype] = [r.to_text() for r in answers]
                except Exception:
                    data["dns"][rtype] = []
        else:
            try:
                ip = socket.gethostbyname(self.host)
                data["dns"]["A"] = [ip]
            except Exception:
                data["dns"]["A"] = []

        # IP & GeoIP
        try:
            ips = [ip for rtype in ["A", "AAAA"] for ip in data["dns"].get(rtype, [])]
            clean_ips = []
            for ip in ips:
                clean_ips.append(ip.split(' ')[-1] if ' ' in ip else ip)

            unique_ips = list(set(clean_ips))
            
            if requests is not None:
                for ip in unique_ips[:3]:
                    geo = {"ip": ip}
                    try:
                        g_resp = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,org,hosting", timeout=3).json()
                        if g_resp.get("status") == "success":
                            geo.update(g_resp)
                            del geo["status"]
                    except Exception:
                        geo["error"] = "GeoIP lookup failed"
                    data["ip_info"].append(geo)
        except Exception as e:
            data["ip_error"] = str(e)
            
        return data

    def _get_ssl_info(self):
        if not self.host: return {}
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE # Just fetch info, don't block
            with socket.create_connection((self.host, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    if not cert: 
                        return {"error": "Could not retrieve certificate chain"}
                    pass
            
            ctx = ssl.create_default_context()
            with socket.create_connection((self.host, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()
                    return {
                        "issued_to": dict(x[0] for x in cert.get('subject', [])),
                        "issued_by": dict(x[0] for x in cert.get('issuer', [])),
                        "valid_from": cert.get('notBefore'),
                        "valid_to": cert.get('notAfter'),
                        "version": cert.get('version')
                    }
        except Exception as e:
            return {"error": f"SSL Handshake Failed: {str(e)}"}

    def _do_whois(self):
        if whois is None or not hasattr(whois, "whois"):
            return {"error": "whois module not installed"}
        try:
            w = whois.whois(self.domain)
            result = {}
            for k, v in w.items():
                if isinstance(v, (list, tuple)):
                    result[k] = [str(x) for x in v]
                else:
                    result[k] = str(v)
            return result
        except Exception as e:
            return {"error": str(e)}

    def _parse_html(self, html):
        if BeautifulSoup is not None:
            try:
                soup = BeautifulSoup(html, "html.parser")
                return {
                    "title": soup.title.string.strip() if soup.title else "No Title",
                    "meta_desc": (soup.find("meta", attrs={"name":"description"}) or {}).get("content", "None"),
                    "links_count": len(soup.find_all("a")),
                    "scripts_count": len(soup.find_all("script")),
                    "generator": (soup.find("meta", attrs={"name":"generator"}) or {}).get("content", "Unknown")
                }
            except Exception:
                return {}
        else:
            title_match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
            title = title_match.group(1).strip() if title_match else "No Title"
            links = len(re.findall(r"<a\s+[^>]*href=", html, re.IGNORECASE))
            scripts = len(re.findall(r"<script\b", html, re.IGNORECASE))
            return {
                "title": title,
                "meta_desc": "None",
                "links_count": links,
                "scripts_count": scripts,
                "generator": "Unknown"
            }

    def _check_wayback(self):
        if requests is None:
            return {"error": "requests library is not installed"}
        try:
            url = f"https://archive.org/wayback/available?url={self.url}"
            r = requests.get(url, timeout=5).json()
            snap = r.get("archived_snapshots", {}).get("closest", {})
            return {"available": bool(snap), "last_snapshot": snap.get("timestamp"), "link": snap.get("url")}
        except Exception:
            return {"error": "Wayback check failed"}

    def _analyze_heuristics(self):
        flags = []
        # Check if host is an IP address
        try:
            ipaddress.ip_address(self.host)
            flags.append("Host is an IP address (suspicious)")
        except ValueError:
            pass
        
        if len(self.url) > 75:
            flags.append("URL is unusually long (>75 chars)")
        if "@" in self.url:
            flags.append("URL contains '@' symbol (potential obscuring)")
        if self.domain.count(".") > 3:
            flags.append("Deep subdomain nesting")
            
        return flags

    def _calculate_risk(self):
        score = 0
        reasons = []
        
        # SSL
        if not self.report["http"].get("is_secure"):
            score += 40
            reasons.append("Not using HTTPS")
        elif "error" in self.report.get("ssl", {}):
            score += 30
            reasons.append("SSL Certificate Invalid/Error")

        # Headers
        sec = self.report["http"].get("security_headers", {})
        missing_count = sum(1 for v in sec.values() if v == "MISSING")
        if missing_count > 3:
            score += 10
            reasons.append("Missing critical security headers")

        # Redirects
        if len(self.report["http"].get("redirects", [])) > 2:
            score += 5
            reasons.append("Multiple redirects detected")

        # Heuristics
        heur = self.report.get("heuristics", [])
        if heur:
            score += 20
            reasons.extend(heur)

        # Level
        if score >= 60: level = "HIGH"
        elif score >= 30: level = "MEDIUM"
        else: level = "LOW"
        
        return {"score": score, "level": level, "factors": reasons}


# ---------- GUI ----------

class ModernInspectorGUI:
    def __init__(self, root):
        self.root = root
        root.title("Link Inspector PRO")
        root.geometry("1100x750")
        self.setup_styles()
        
        # Layout: Sidebar (Left) and Main Content (Right)
        self.main_container = ttk.Frame(root)
        self.main_container.pack(fill=tk.BOTH, expand=True)

        # --- Left Sidebar ---
        self.sidebar = tk.Frame(self.main_container, bg=COLOR_PANEL, width=200)
        self.sidebar.pack(side=tk.LEFT, fill=tk.Y)
        self.sidebar.pack_propagate(False)

        tk.Label(self.sidebar, text="INSPECTOR\nPRO", bg=COLOR_PANEL, fg=COLOR_SUCCESS, 
                 font=("Courier New", 20, "bold")).pack(pady=20)

        self.btn_dashboard = self.create_nav_btn("Dashboard", lambda: self.show_tab(self.tab_dashboard))
        self.btn_security = self.create_nav_btn("Security & SSL", lambda: self.show_tab(self.tab_security))
        self.btn_network = self.create_nav_btn("Network & Geo", lambda: self.show_tab(self.tab_network))
        self.btn_content = self.create_nav_btn("Content & HTML", lambda: self.show_tab(self.tab_content))
        self.btn_json = self.create_nav_btn("Raw JSON", lambda: self.show_tab(self.tab_json))

        # --- Right Content Area ---
        self.content_area = ttk.Frame(self.main_container)
        self.content_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # Input Bar (Top of content)
        self.input_frame = tk.Frame(self.content_area, bg=COLOR_BG, height=60)
        self.input_frame.pack(side=tk.TOP, fill=tk.X)
        
        tk.Label(self.input_frame, text="URL:", bg=COLOR_BG, fg=COLOR_FG).pack(side=tk.LEFT, padx=10)
        self.url_entry = tk.Entry(self.input_frame, bg="#333", fg="white", insertbackground="white", width=60, font=("Consolas", 11))
        self.url_entry.pack(side=tk.LEFT, padx=5, pady=15)
        self.url_entry.bind("<Return>", lambda e: self.start_scan())

        self.scan_btn = tk.Button(self.input_frame, text="SCAN TARGET", bg=COLOR_ACCENT, fg="white", 
                                  font=("Arial", 10, "bold"), command=self.start_scan, relief=tk.FLAT)
        self.scan_btn.pack(side=tk.LEFT, padx=10)
        
        self.status_lbl = tk.Label(self.input_frame, text="Ready", bg=COLOR_BG, fg="gray")
        self.status_lbl.pack(side=tk.RIGHT, padx=15)

        # Notebook (Hidden tabs, controlled by sidebar)
        self.nb = ttk.Notebook(self.content_area)
        self.nb.pack(fill=tk.BOTH, expand=True)

        # --- Define Tabs ---
        self.tab_dashboard = self.create_tab_frame()
        self.tab_security = self.create_tab_frame()
        self.tab_network = self.create_tab_frame()
        self.tab_content = self.create_tab_frame()
        self.tab_json = self.create_tab_frame()
        
        self.nb.add(self.tab_dashboard, text="Dash")
        self.nb.add(self.tab_security, text="Sec")
        self.nb.add(self.tab_network, text="Net")
        self.nb.add(self.tab_content, text="Con")
        self.nb.add(self.tab_json, text="JSON")
        
        # Hide actual notebook tabs to use sidebar
        self.nb.tabs() # Necessary to initialize
        self.root.update_idletasks()
        # Hack to hide standard tabs depending on OS, but usually just relying on style is easier.
        # For this "Pro" feel, we will leave standard tabs visible as backup but mainly use sidebar.
        
        self.init_dashboard_tab()
        self.init_text_tab(self.tab_security)
        self.init_text_tab(self.tab_network)
        self.init_text_tab(self.tab_content)
        self.init_text_tab(self.tab_json)

        # Worker Queue
        self.q = queue.Queue()
        self.root.after(100, self.process_queue)

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        
        style.configure("TFrame", background=COLOR_BG)
        style.configure("TNotebook", background=COLOR_BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=COLOR_PANEL, foreground=COLOR_FG, padding=[10, 5])
        style.map("TNotebook.Tab", background=[("selected", COLOR_ACCENT)], foreground=[("selected", "white")])
        style.configure("Header.TLabel", background=COLOR_BG, foreground="white", font=("Segoe UI", 14, "bold"))
        style.configure("Sub.TLabel", background=COLOR_BG, foreground=COLOR_ACCENT, font=("Segoe UI", 11, "bold"))
        style.configure("Card.TFrame", background=COLOR_PANEL, relief="flat")

    def create_nav_btn(self, text, command):
        btn = tk.Button(self.sidebar, text=text, bg=COLOR_PANEL, fg=COLOR_FG, bd=0, 
                        activebackground=COLOR_ACCENT, activeforeground="white",
                        font=("Segoe UI", 11), pady=10, command=command, anchor="w", padx=20)
        btn.pack(fill=tk.X, pady=2)
        return btn

    def create_tab_frame(self):
        f = ttk.Frame(self.nb, padding=15)
        return f

    def show_tab(self, tab_frame):
        self.nb.select(tab_frame)

    def init_dashboard_tab(self):
        # Grid layout for dashboard
        self.dash_grid = ttk.Frame(self.tab_dashboard)
        self.dash_grid.pack(fill=tk.BOTH, expand=True)
        
        # Risk Score Card
        self.card_risk = tk.LabelFrame(self.dash_grid, text="Security Risk Level", bg=COLOR_PANEL, fg="white", font=("Segoe UI", 12, "bold"), padx=10, pady=10)
        self.card_risk.place(relx=0.0, rely=0.0, relwidth=0.48, relheight=0.3)
        self.lbl_risk_val = tk.Label(self.card_risk, text="--", bg=COLOR_PANEL, fg="gray", font=("Arial", 30, "bold"))
        self.lbl_risk_val.pack(expand=True)
        self.lbl_risk_detail = tk.Label(self.card_risk, text="Waiting for scan...", bg=COLOR_PANEL, fg="gray")
        self.lbl_risk_detail.pack()

        # Server Info Card
        self.card_server = tk.LabelFrame(self.dash_grid, text="Host Intelligence", bg=COLOR_PANEL, fg="white", font=("Segoe UI", 12, "bold"), padx=10, pady=10)
        self.card_server.place(relx=0.5, rely=0.0, relwidth=0.5, relheight=0.3)
        self.lbl_server_txt = tk.Label(self.card_server, text="--", bg=COLOR_PANEL, fg="white", justify=tk.LEFT)
        self.lbl_server_txt.pack(anchor="w", expand=True)

        # Console Output
        tk.Label(self.dash_grid, text="Live Activity Log", bg=COLOR_BG, fg=COLOR_ACCENT).place(relx=0, rely=0.32)
        self.txt_log = ScrolledText(self.dash_grid, bg="#111", fg="#0f0", font=("Consolas", 10), insertbackground="white")
        self.txt_log.place(relx=0, rely=0.36, relwidth=1.0, relheight=0.64)
        self.txt_log.tag_config("INFO", foreground="#00bfff")
        self.txt_log.tag_config("ERROR", foreground=COLOR_ERROR)
        self.txt_log.tag_config("SUCCESS", foreground=COLOR_SUCCESS)

    def init_text_tab(self, parent):
        txt = ScrolledText(parent, bg=COLOR_PANEL, fg=COLOR_FG, font=("Consolas", 11), padx=10, pady=10)
        txt.pack(fill=tk.BOTH, expand=True)
        parent.text_widget = txt # Attach reference

    # --- LOGIC ---

    def log(self, msg, tag="INFO"):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.txt_log.insert(tk.END, f"[{ts}] {msg}\n", tag)
        self.txt_log.see(tk.END)

    def start_scan(self):
        url = self.url_entry.get().strip()
        if not url: return
        
        self.scan_btn.config(state=tk.DISABLED, text="SCANNING...")
        self.status_lbl.config(text="Initializing...")
        self.txt_log.delete("1.0", tk.END)
        self.log(f"Starting analysis for: {url}", "INFO")
        
        # Reset tabs
        self.lbl_risk_val.config(text="--", fg="gray")
        self.lbl_server_txt.config(text="--")
        for t in [self.tab_security, self.tab_network, self.tab_content, self.tab_json]:
            t.text_widget.delete("1.0", tk.END)

        threading.Thread(target=self.worker, args=(url,), daemon=True).start()

    def worker(self, url):
        analyzer = LinkAnalyzer(url)
        try:
            data = analyzer.run()
            self.q.put(("done", data))
        except Exception as e:
            self.q.put(("error", str(e)))

    def process_queue(self):
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "done":
                    self.display_results(msg[1])
                elif msg[0] == "error":
                    self.log(f"Critical Error: {msg[1]}", "ERROR")
                    self.scan_btn.config(state=tk.NORMAL, text="SCAN TARGET")
        except queue.Empty:
            pass
        self.root.after(100, self.process_queue)

    def display_results(self, report):
        self.scan_btn.config(state=tk.NORMAL, text="SCAN TARGET")
        self.status_lbl.config(text="Complete")
        self.log("Scan completed successfully.", "SUCCESS")

        # 1. Dashboard - Risk
        risk = report.get("risk_assessment", {})
        lvl = risk.get("level", "UNKNOWN")
        score = risk.get("score", 0)
        
        color = COLOR_SUCCESS
        if lvl == "MEDIUM": color = "#ffcc00" # Gold
        if lvl == "HIGH": color = COLOR_ERROR
        
        self.lbl_risk_val.config(text=f"{lvl} (Risk: {score}%)", fg=color)
        factors = "\n".join([f"⚠ {f}" for f in risk.get("factors", [])])
        if not factors: factors = "No significant risks detected."
        self.lbl_risk_detail.config(text=factors, fg="#ccc")

        # 2. Dashboard - Server Info
        http = report.get("http", {})
        net = report.get("network", {})
        
        ip_list = net.get("ip_info", [])
        if ip_list:
            main_ip = ip_list[0]
            loc = f"{main_ip.get('city', '?')}, {main_ip.get('country', '?')}"
            isp = main_ip.get('isp', 'Unknown ISP')
            host_ip = main_ip.get('ip', '?')
        else:
            loc, isp, host_ip = "Unknown", "Unknown", "?"

        status_icon = "🟢" if http.get("status_code") == 200 else "🔴"
        
        srv_text = (
            f"Status: {status_icon} {http.get('status_code')} ({http.get('latency_ms')}ms)\n"
            f"IP: {host_ip}\n"
            f"Location: {loc}\n"
            f"ISP: {isp}\n"
            f"Server: {http.get('headers', {}).get('Server', 'N/A')}"
        )
        self.lbl_server_txt.config(text=srv_text)

        # 3. Fill Tabs
        self.fill_text_tab(self.tab_json.text_widget, json.dumps(report, indent=2), "white")
        
        # Security Tab formatting
        sec_txt = f"--- SSL CERTIFICATE ---\n{json.dumps(report.get('ssl'), indent=2)}\n\n"
        sec_txt += f"--- SECURITY HEADERS ---\n{json.dumps(http.get('security_headers'), indent=2)}\n\n"
        sec_txt += f"--- REDIRECT CHAIN ---\n"
        for r in http.get("redirects", []):
            sec_txt += f" -> {r['status']} : {r['url']}\n"
        self.fill_text_tab(self.tab_security.text_widget, sec_txt, "#add8e6")

        # Network Tab
        net_txt = f"--- DNS RECORDS ---\n{json.dumps(net.get('dns'), indent=2)}\n\n"
        net_txt += f"--- WHOIS ---\n{json.dumps(report.get('whois'), indent=2)}\n\n"
        net_txt += f"--- WAYBACK MACHINE ---\n{json.dumps(report.get('wayback'), indent=2)}"
        self.fill_text_tab(self.tab_network.text_widget, net_txt, "#98fb98")

        # Content Tab
        con_txt = f"--- PAGE METADATA ---\n{json.dumps(report.get('content'), indent=2)}\n\n"
        con_txt += f"--- HEURISTICS ---\n{json.dumps(report.get('heuristics'), indent=2)}"
        self.fill_text_tab(self.tab_content.text_widget, con_txt, "#ffd700")

    def fill_text_tab(self, widget, text, color):
        widget.insert(tk.END, text)
        widget.config(fg=color)

def main():
    if tk is None:
        print("Tkinter GUI not available in this environment.")
        return
    root = tk.Tk()
    app = ModernInspectorGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()