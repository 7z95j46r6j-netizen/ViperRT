import tkinter as tk
from tkinter import scrolledtext
import threading
import socket

from core.scanner import port_scan, grab_banner
from core.analyzer import analyze_ports


# ---------------- LOG SYSTEM ----------------

def log(message, color="green"):
    console.configure(state="normal")
    console.insert(tk.END, message + "\n", color)
    console.configure(state="disabled")
    console.see(tk.END)


def clear_console():
    console.configure(state="normal")
    console.delete(1.0, tk.END)
    console.configure(state="disabled")


# ---------------- SCAN ENGINE ----------------

def start_scan():
    target = target_entry.get().strip()

    if not target:
        log("[!] Please enter a target.", "red")
        return

    threading.Thread(target=run_scan, args=(target,), daemon=True).start()


def resolve_target(target):
    try:
        ip = socket.gethostbyname(target)
        return ip
    except:
        return None


def run_scan(target):

    ip = resolve_target(target)

    if not ip:
        log("[!] Could not resolve target.", "red")
        return

    log("\n[+] Target Locked: " + target, "cyan")
    log("[+] Resolved IP: " + ip, "cyan")
    log("[+] Initiating Recon Phase...", "yellow")

    open_ports = port_scan(ip, 1, 65535)

    if not open_ports:
        log("[!] No open ports detected.", "red")
        return

    log("[+] Open Ports Discovered: " + str(open_ports), "green")
    log("[+] Performing Service Fingerprinting...", "yellow")

    banners = {}

    for port in open_ports:
        banner = grab_banner(ip, port)
        banners[port] = banner

    log("[+] Performing Risk Analysis...", "yellow")

    risk_report, overall = analyze_ports(open_ports, banners)

    log("\n==================== ATTACK SURFACE ====================", "yellow")

    for item in risk_report:

        port = item["port"]
        service = item["service"]
        fingerprint = item["fingerprint"]
        risk = item["risk"]
        description = item["description"]

        if risk == "HIGH":
            color = "red"
        elif risk == "MEDIUM":
            color = "yellow"
        else:
            color = "green"

        log(f"Port {port} | {service} | {fingerprint} | {risk}", color)
        log(f"   ↳ {description}", color)

        banner = banners.get(port)

        if banner:
            log(f"   ↳ Banner: {banner}", "cyan")

    log("\n========================================================", "yellow")

    if overall == "CRITICAL":
        overall_color = "red"
    elif overall == "HIGH":
        overall_color = "red"
    elif overall == "MEDIUM":
        overall_color = "yellow"
    else:
        overall_color = "green"

    log("\nOVERALL RISK LEVEL: " + overall, overall_color)
    log("========================================================\n", "yellow")


# ---------------- GUI ----------------

root = tk.Tk()
root.title("ViperRT - Red Team Control Console")
root.geometry("950x650")
root.configure(bg="black")

title = tk.Label(
    root,
    text="ViperRT Red Team Console",
    fg="lime",
    bg="black",
    font=("Courier", 20)
)

title.pack(pady=10)

frame = tk.Frame(root, bg="black")
frame.pack()

target_label = tk.Label(
    frame,
    text="Target:",
    fg="lime",
    bg="black",
    font=("Courier", 12)
)

target_label.grid(row=0, column=0, padx=5)

target_entry = tk.Entry(
    frame,
    width=35,
    bg="black",
    fg="lime",
    insertbackground="lime",
    font=("Courier", 12)
)

target_entry.grid(row=0, column=1, padx=5)

scan_button = tk.Button(
    frame,
    text="Start Scan",
    command=start_scan,
    bg="black",
    fg="lime",
    font=("Courier", 11)
)

scan_button.grid(row=0, column=2, padx=5)

clear_button = tk.Button(
    frame,
    text="Clear Console",
    command=clear_console,
    bg="black",
    fg="lime",
    font=("Courier", 11)
)

clear_button.grid(row=0, column=3, padx=5)

console = scrolledtext.ScrolledText(
    root,
    bg="black",
    fg="lime",
    insertbackground="lime",
    font=("Courier", 11)
)

console.pack(fill="both", expand=True, padx=15, pady=15)

console.tag_config("red", foreground="red")
console.tag_config("green", foreground="lime")
console.tag_config("yellow", foreground="yellow")
console.tag_config("cyan", foreground="cyan")

console.insert(tk.END, ">> ViperRT Ready...\n", "green")
console.configure(state="disabled")

root.mainloop()
