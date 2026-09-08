# instagram_gui_tool.py
# Single-file GUI wrapper for crawler.py and liker.py functionality.
#
# Usage:
#   python instagram_gui_tool.py
#
# Requirements (install if not present):
#   pip install -r requirements.txt
#
# This GUI tries to import your project's modules:
#   - crawler.py  (functions: get_posts_by_user, get_profile, get_posts_by_hashtag)
#   - liker.py    (we recreate similar action using InsCrawler.auto_like)
# If imports fail, the GUI will show an error message explaining missing dependencies.

import threading
import json
import traceback
try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    from tkinter.scrolledtext import ScrolledText
except ImportError:
    tk = None
    ttk = None
    filedialog = None
    messagebox = None
    ScrolledText = None

# Try to import project modules (crawler.py & inscrawler)
_import_error = None
try:
    import crawler as project_crawler
except Exception as e:
    project_crawler = None
    _import_error = e

try:
    # liker.py doesn't expose functions; we will directly import InsCrawler
    from inscrawler import InsCrawler
except Exception as e:
    if _import_error is None:
        _import_error = e
    InsCrawler = None

root = None
ent_username = None
ent_tag = None
ent_number = None
var_detail = None
var_debug = None
txt_output = None

# Helper: run function in a worker thread and update UI
def run_in_thread(fn, on_done=None):
    def wrapper():
        try:
            result = fn()
            if on_done and root is not None:
                root.after(0, on_done, result, None)
        except Exception as e:
            tb = traceback.format_exc()
            if on_done and root is not None:
                root.after(0, on_done, None, tb)
    t = threading.Thread(target=wrapper, daemon=True)
    t.start()

# GUI actions
def append_log(text):
    if txt_output is None:
        print(text)
        return
    txt_output.configure(state="normal")
    txt_output.insert(tk.END, text + "\n")
    txt_output.see(tk.END)
    txt_output.configure(state="disabled")

def clear_log():
    if txt_output is None:
        return
    txt_output.configure(state="normal")
    txt_output.delete("1.0", tk.END)
    txt_output.configure(state="disabled")

def save_output():
    if txt_output is None or filedialog is None:
        return
    content = txt_output.get("1.0", tk.END).strip()
    if not content:
        if messagebox:
            messagebox.showinfo("Save", "Nothing to save.")
        return
    file = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON","*.json"),("Text","*.txt"),("All files","*.*")])
    if file:
        with open(file, "w", encoding="utf8") as f:
            f.write(content)
        if messagebox:
            messagebox.showinfo("Save", f"Saved to {file}")

# Core operations: call into crawler/inscrawler
def action_get_user_posts():
    username = ent_username.get().strip()
    number = int(ent_number.get() or 0)
    detail = var_detail.get()
    debug = var_debug.get()
    if not username:
        messagebox.showwarning("Input missing", "Please enter username.")
        return
    clear_log()
    append_log(f"Fetching posts by user '{username}' (n={number}, detail={detail}) ...")

    def job():
        if project_crawler is None:
            raise RuntimeError(f"Could not import crawler module: {_import_error}")
        return project_crawler.get_posts_by_user(username, number or None, detail, debug)

    def done(result, tb):
        if tb:
            append_log("Error:\n" + tb)
            messagebox.showerror("Error", "See output for traceback.")
            return
        pretty = json.dumps(result, ensure_ascii=False, indent=2)
        clear_log()
        append_log(pretty)

    run_in_thread(job, on_done=done)

def action_get_profile():
    username = ent_username.get().strip()
    if not username:
        messagebox.showwarning("Input missing", "Please enter username.")
        return
    clear_log()
    append_log(f"Fetching profile for '{username}' ...")

    def job():
        if project_crawler is None:
            raise RuntimeError(f"Could not import crawler module: {_import_error}")
        return project_crawler.get_profile(username)

    def done(result, tb):
        if tb:
            append_log("Error:\n" + tb)
            messagebox.showerror("Error", "See output for traceback.")
            return
        pretty = json.dumps(result, ensure_ascii=False, indent=2)
        clear_log()
        append_log(pretty)

    run_in_thread(job, on_done=done)

def action_get_hashtag():
    tag = ent_tag.get().strip()
    number = int(ent_number.get() or 0)
    debug = var_debug.get()
    if not tag:
        messagebox.showwarning("Input missing", "Please enter tag.")
        return
    clear_log()
    append_log(f"Fetching latest posts for tag '{tag}' (n={number}) ...")

    def job():
        if project_crawler is None:
            raise RuntimeError(f"Could not import crawler module: {_import_error}")
        return project_crawler.get_posts_by_hashtag(tag, number or None, debug)

    def done(result, tb):
        if tb:
            append_log("Error:\n" + tb)
            messagebox.showerror("Error", "See output for traceback.")
            return
        pretty = json.dumps(result, ensure_ascii=False, indent=2)
        clear_log()
        append_log(pretty)

    run_in_thread(job, on_done=done)

def action_auto_like():
    tag = ent_tag.get().strip()
    username = ent_username.get().strip()
    number = int(ent_number.get() or 0)
    # Liker supports hashtag mode based on liker.py originally; we'll attempt to call InsCrawler.auto_like
    if not InsCrawler:
        messagebox.showerror("Missing dependency", f"Could not import InsCrawler: {_import_error}")
        return
    if not tag and not username:
        messagebox.showwarning("Input missing", "Enter a hashtag or a username for liking (hashtag preferred).")
        return
    clear_log()
    append_log("Starting auto-like (this will open browser via selenium and perform likes).")
    append_log("Make sure you have configured 'inscrawler' settings and required drivers (geckodriver/chromedriver).")

    def job():
        # Create InsCrawler instance similar to liker.py
        ins = InsCrawler(has_screen=True)
        if tag:
            append_log("Calling auto_like by tag...")
            # auto_like signature in liker.py: auto_like(tag=args.hashtag, maximum=args.number)
            # We'll call with provided maximum (0 or None => uses default)
            return ins.auto_like(tag=tag, maximum=(number or None))
        else:
            # If user provided username, some projects may support liking user's posts; fallback:
            return ins.auto_like(user=username, maximum=(number or None))

    def done(result, tb):
        if tb:
            append_log("Error:\n" + tb)
            messagebox.showerror("Error", "See output for traceback.")
            return
        append_log("Auto-like finished. See logs above or terminal for details.")
        append_log(str(result))

    run_in_thread(job, on_done=done)

def show_about():
    msg = (
        "Instagram GUI Tool\n\n"
        "This GUI wraps your project's crawler and liker functionality.\n"
        "It will call functions from crawler.py and InsCrawler from your inscrawler package.\n\n"
        "Make sure requirements are installed (see requirements.txt) and proper browser driver is available for Selenium.\n"
    )
    messagebox.showinfo("About", msg)

# Build UI
def build_gui():
    global root, ent_username, ent_tag, ent_number, var_detail, var_debug, txt_output
    if tk is None:
        print("tkinter is not available in this environment.")
        return
    root = tk.Tk()
    root.title("Instagram Crawler & Liker - GUI")
    root.geometry("900x700")

    frm = ttk.Frame(root, padding=10)
    frm.pack(fill=tk.BOTH, expand=True)

    # Top: inputs
    top = ttk.LabelFrame(frm, text="Inputs", padding=8)
    top.pack(fill=tk.X, padx=4, pady=4)

    ttk.Label(top, text="Username:").grid(row=0, column=0, sticky=tk.W, padx=4, pady=4)
    ent_username = ttk.Entry(top, width=30)
    ent_username.grid(row=0, column=1, sticky=tk.W, padx=4, pady=4)

    ttk.Label(top, text="Hashtag (without #):").grid(row=0, column=2, sticky=tk.W, padx=4, pady=4)
    ent_tag = ttk.Entry(top, width=30)
    ent_tag.grid(row=0, column=3, sticky=tk.W, padx=4, pady=4)

    ttk.Label(top, text="Number (n):").grid(row=1, column=0, sticky=tk.W, padx=4, pady=4)
    ent_number = ttk.Entry(top, width=10)
    ent_number.insert(0, "100")
    ent_number.grid(row=1, column=1, sticky=tk.W, padx=4, pady=4)

    var_detail = tk.BooleanVar(value=False)
    chk_detail = ttk.Checkbutton(top, text="Detailed posts", variable=var_detail)
    chk_detail.grid(row=1, column=2, sticky=tk.W, padx=4, pady=4)

    var_debug = tk.BooleanVar(value=False)
    chk_debug = ttk.Checkbutton(top, text="Debug (show browser)", variable=var_debug)
    chk_debug.grid(row=1, column=3, sticky=tk.W, padx=4, pady=4)

    # Middle: action buttons
    actions = ttk.LabelFrame(frm, text="Actions", padding=8)
    actions.pack(fill=tk.X, padx=4, pady=4)

    btn_user_posts = ttk.Button(actions, text="Get User Posts", command=action_get_user_posts)
    btn_user_posts.grid(row=0, column=0, padx=6, pady=6)

    btn_profile = ttk.Button(actions, text="Get Profile", command=action_get_profile)
    btn_profile.grid(row=0, column=1, padx=6, pady=6)

    btn_hashtag = ttk.Button(actions, text="Get Hashtag Posts", command=action_get_hashtag)
    btn_hashtag.grid(row=0, column=2, padx=6, pady=6)

    btn_like = ttk.Button(actions, text="Auto Like (hashtag)", command=action_auto_like)
    btn_like.grid(row=0, column=3, padx=6, pady=6)

    btn_save = ttk.Button(actions, text="Save Output...", command=save_output)
    btn_save.grid(row=0, column=4, padx=6, pady=6)

    btn_clear = ttk.Button(actions, text="Clear Output", command=clear_log)
    btn_clear.grid(row=0, column=5, padx=6, pady=6)

    btn_about = ttk.Button(actions, text="About", command=show_about)
    btn_about.grid(row=0, column=6, padx=6, pady=6)

    # Bottom: output text area
    out_frame = ttk.LabelFrame(frm, text="Output / Logs", padding=8)
    out_frame.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)
    txt_output = ScrolledText(out_frame, wrap=tk.WORD, height=25, state="disabled")
    txt_output.pack(fill=tk.BOTH, expand=True)

    # If import error, show a warning area
    if _import_error:
        append_log("Warning: there were import errors when loading project modules.")
        append_log(str(_import_error))
        append_log("Make sure you have installed requirements (pip install -r requirements.txt) and that 'inscrawler' package is accessible.")

    # Start UI
    root.mainloop()


def main():
    build_gui()


if __name__ == "__main__":
    main()
