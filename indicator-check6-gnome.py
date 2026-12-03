#!/usr/bin/env python3

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("AyatanaAppIndicator3", "0.1")

from gi.repository import Gtk, AyatanaAppIndicator3, GLib

import configparser
import datetime
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import threading
import urllib.request
from pathlib import Path


SKIP_FILESYSTEMS = {
    "squashfs",
    "tmpfs",
    "devtmpfs",
    "overlay",
    "proc",
    "sysfs",
    "cgroup2",
    "devpts",
    "securityfs",
    "pstore",
    "debugfs",
    "tracefs",
    "hugetlbfs",
    "mqueue",
    "fusectl",
    "configfs",
    "autofs",
    "efivarfs",
    "bpf",
    "ramfs",
    "nsfs",
}


class LinuxSystemMonitor:
    def __init__(self):
        self._prev_total = None
        self._prev_idle = None
        self._prev_proc_total = None
        self._prev_proc_ticks = {}
        self._page_size = os.sysconf("SC_PAGESIZE") if hasattr(os, "sysconf") else 4096
        self.cpu_count = max(1, os.cpu_count() or 1)

    def _read_total_cpu_times(self):
        try:
            with open("/proc/stat", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("cpu "):
                        parts = [int(x) for x in line.split()[1:]]
                        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
                        return sum(parts), idle
        except (OSError, ValueError):
            pass
        return 0, 0

    def cpu_percent(self):
        total, idle = self._read_total_cpu_times()
        if self._prev_total is None:
            self._prev_total = total
            self._prev_idle = idle
            return 0.0

        delta_total = total - self._prev_total
        delta_idle = idle - self._prev_idle
        self._prev_total = total
        self._prev_idle = idle

        if delta_total <= 0:
            return 0.0
        busy = max(0, delta_total - delta_idle)
        return min(100.0, (busy / delta_total) * 100.0)

    def memory_info(self):
        info = {}
        try:
            with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    key, _, rest = line.partition(":")
                    val_kb = rest.strip().split()[0] if rest.strip() else "0"
                    if val_kb.isdigit():
                        info[key] = int(val_kb) * 1024
        except OSError:
            pass

        ram_total = info.get("MemTotal", 0)
        ram_available = info.get("MemAvailable", info.get("MemFree", 0))
        ram_used = max(0, ram_total - ram_available)
        ram_percent = (ram_used / ram_total * 100.0) if ram_total > 0 else 0.0

        swap_total = info.get("SwapTotal", 0)
        swap_free = info.get("SwapFree", 0)
        swap_used = max(0, swap_total - swap_free)
        swap_percent = (swap_used / swap_total * 100.0) if swap_total > 0 else 0.0

        return {
            "ram_total": ram_total,
            "ram_used": ram_used,
            "ram_free": max(0, ram_available),
            "ram_percent": ram_percent,
            "swap_total": swap_total,
            "swap_used": swap_used,
            "swap_free": swap_free,
            "swap_percent": swap_percent,
        }

    def virtual_memory(self):
        m = self.memory_info()
        return {"total": m["ram_total"], "used": m["ram_used"], "percent": m["ram_percent"]}

    def _read_proc_swap_bytes(self, entry):
        try:
            status_raw = (entry / "status").read_text(encoding="utf-8", errors="replace")
            for line in status_raw.splitlines():
                if line.startswith("VmSwap:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return int(parts[1]) * 1024
        except OSError:
            pass
        return 0

    def sample_processes_baseline(self):
        total_cpu, _ = self._read_total_cpu_times()
        self._prev_proc_total = total_cpu
        try:
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                try:
                    stat_raw = (entry / "stat").read_text(encoding="utf-8", errors="replace")
                    rpar = stat_raw.rfind(")")
                    if rpar == -1:
                        continue
                    fields = stat_raw[rpar + 2 :].split()
                    utime = int(fields[11])
                    stime = int(fields[12])
                    self._prev_proc_ticks[pid] = utime + stime
                except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError, ValueError, OSError):
                    continue
        except OSError:
            pass

    def top_processes(self, limit=5):
        total_cpu, _ = self._read_total_cpu_times()
        if self._prev_proc_total is None:
            self._prev_proc_total = total_cpu
            delta_total = 0
        else:
            delta_total = max(0, total_cpu - self._prev_proc_total)
            self._prev_proc_total = total_cpu

        mem = self.memory_info()
        mem_total = max(1, mem["ram_total"])
        swap_total = max(1, mem["swap_total"])
        num_cpus = self.cpu_count

        procs = []
        current_pids = set()

        try:
            proc_entries = list(Path("/proc").iterdir())
        except OSError:
            proc_entries = []

        for entry in proc_entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            current_pids.add(pid)
            try:
                stat_raw = (entry / "stat").read_text(encoding="utf-8", errors="replace")
                rpar = stat_raw.rfind(")")
                if rpar == -1:
                    continue
                comm = stat_raw[stat_raw.find("(") + 1 : rpar]
                fields = stat_raw[rpar + 2 :].split()
                utime = int(fields[11])
                stime = int(fields[12])
                rss_pages = int(fields[21])
                rss_bytes = max(0, rss_pages) * self._page_size
                swap_bytes = self._read_proc_swap_bytes(entry)

                proc_ticks = utime + stime
                prev_ticks = self._prev_proc_ticks.get(pid)
                self._prev_proc_ticks[pid] = proc_ticks

                if prev_ticks is None or delta_total <= 0:
                    cpu_pct = 0.0
                else:
                    dp = max(0, proc_ticks - prev_ticks)
                    cpu_pct = (dp / delta_total) * 100.0 * num_cpus

                ram_mb = rss_bytes / (1024 * 1024)
                ram_pct = (rss_bytes / mem_total) * 100.0
                swap_mb = swap_bytes / (1024 * 1024)
                swap_pct = (swap_bytes / swap_total) * 100.0 if mem["swap_total"] > 0 else 0.0

                procs.append({
                    "pid": pid,
                    "name": comm or "nieznany",
                    "cpu": cpu_pct,
                    "ram_mb": ram_mb,
                    "ram_pct": ram_pct,
                    "swap_mb": swap_mb,
                    "swap_pct": swap_pct,
                })
            except (FileNotFoundError, ProcessLookupError, PermissionError, IndexError, ValueError, OSError):
                continue

        self._prev_proc_ticks = {
            k: v for k, v in self._prev_proc_ticks.items() if k in current_pids
        }

        by_cpu = sorted(procs, key=lambda p: p["cpu"], reverse=True)[:limit]
        by_ram = sorted(procs, key=lambda p: p["ram_mb"], reverse=True)[:limit]
        by_swap = sorted(
            [p for p in procs if p["swap_mb"] > 0.1],
            key=lambda p: p["swap_mb"],
            reverse=True,
        )[:limit]
        return by_cpu, by_ram, by_swap

    def send_signal(self, pid, sig):
        os.kill(int(pid), sig)

    def disk_partitions(self):
        seen = set()
        results = []

        try:
            with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError:
            return results

        for line in lines:
            parts = line.split()
            if len(parts) < 3:
                continue
            _, mountpoint, fstype = parts[0], parts[1], parts[2]
            mountpoint = mountpoint.replace("\\040", " ")
            if mountpoint in seen or fstype in SKIP_FILESYSTEMS:
                continue
            try:
                st = os.statvfs(mountpoint)
                total = st.f_blocks * st.f_frsize
                free = st.f_bavail * st.f_frsize
                used = max(0, total - free)
                if total <= 0:
                    continue
                seen.add(mountpoint)
                pct = (used / total) * 100.0
                results.append({
                    "mountpoint": mountpoint,
                    "used_gb": used / (1024 ** 3),
                    "total_gb": total / (1024 ** 3),
                    "percent": pct,
                })
            except OSError:
                continue

        return results


APP_ID = "vpn-country-indicator"
UFW_APP_ID = "ufw-indicator"
CHECK_INTERVAL_SECONDS = 60

DEFAULT_MONITORED_SERVICES = [
    "clamav-daemon",
    "clamav-freshclam",
    "docker",
    "bluetooth",
]

DESKTOP_SEARCH_DIRS = [
    Path("/usr/share/applications"),
    Path.home() / ".local" / "share" / "applications",
    Path("/var/lib/flatpak/exports/share/applications"),
    Path("/var/lib/snapd/desktop/applications"),
]

CACHE_DIR = Path.home() / ".cache" / APP_ID
CONFIG_DIR = Path.home() / ".config" / APP_ID
FLAG_DIR = CONFIG_DIR / "flags"
CONFIG_FILE = CONFIG_DIR / "config.json"
BACKUP_ROOT = CONFIG_DIR / "backups"
AUTOSTART_DIR = Path.home() / ".config" / "autostart"

FLAG_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_DIR.mkdir(parents=True, exist_ok=True)
BACKUP_ROOT.mkdir(parents=True, exist_ok=True)

MONITORED_SERVICES = list(DEFAULT_MONITORED_SERVICES)
COUNTRY_FLAGS_MAP = {}
sysmon = LinuxSystemMonitor()

state = {
    "ip": None,
    "country": None,
    "code": None,
    "icon": None,
    "flag_missing": False,
    "busy": False,
    "cpu_total": 0.0,
    "ram_percent": 0.0,
    "swap_percent": 0.0,
    "ufw_enabled": False,
}

indicator = None
ufw_indicator = None
status_item = None
memory_summary_item = None
resource_rows = {}
swap_rows = []
disk_menu = None
services_menu = None
autostart_menu = None
firewall_status_item = None


def load_config():
    global MONITORED_SERVICES, CHECK_INTERVAL_SECONDS, COUNTRY_FLAGS_MAP
    if not CONFIG_FILE.exists():
        return
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        services = data.get("monitored_services")
        if isinstance(services, list) and all(isinstance(x, str) for x in services):
            MONITORED_SERVICES = services
        interval = data.get("check_interval_seconds")
        if isinstance(interval, int) and interval >= 5:
            CHECK_INTERVAL_SECONDS = interval
        flags_map = data.get("country_flags")
        if isinstance(flags_map, dict):
            COUNTRY_FLAGS_MAP = {str(k): str(v) for k, v in flags_map.items()}
    except Exception:
        pass


def save_config():
    payload = {
        "monitored_services": MONITORED_SERVICES,
        "check_interval_seconds": CHECK_INTERVAL_SECONDS,
        "country_flags": COUNTRY_FLAGS_MAP,
    }
    CONFIG_FILE.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def format_bytes(num_bytes):
    value = float(max(0, num_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TiB"


def calc_path_size(target):
    p = Path(target)
    if not p.exists():
        return 0
    if p.is_symlink() or p.is_file():
        try:
            return p.stat().st_size
        except OSError:
            return 0
    total = 0
    for root, dirs, files in os.walk(p, followlinks=False):
        dirs[:] = [d for d in dirs if not Path(root, d).is_symlink()]
        for fname in files:
            fpath = Path(root) / fname
            if fpath.is_symlink():
                continue
            try:
                total += fpath.stat().st_size
            except OSError:
                continue
    return total


def scan_cleanup_preview():
    home = Path.home()
    categories = [
        ("Package Caches (APT)", [Path("/var/cache/apt/archives")]),
        ("Crash Reports", [Path("/var/crash"), home / ".local" / "share" / "apport"]),
        ("Application Logs (uÅ¼ytkownika)", [home / ".local" / "state"]),
        (
            "Application & Browser Caches",
            [
                home / ".cache",
                home / "snap" / "firefox" / "common" / ".cache",
                home / "snap" / "google-chrome" / "common" / ".cache",
                home / "snap" / "chromium" / "common" / ".cache",
                home / ".var" / "app" / "org.mozilla.firefox" / "cache",
                home / ".var" / "app" / "com.google.Chrome" / "cache",
                home / ".var" / "app" / "com.microsoft.Edge" / "cache",
            ],
        ),
        ("Trash (Kosz)", [home / ".local" / "share" / "Trash" / "files"]),
    ]

    lines = []
    grand_total = 0

    for label, paths in categories:
        cat_size = 0
        seen = set()
        for p in paths:
            rp = str(p.resolve()) if p.exists() else str(p)
            if rp in seen:
                continue
            seen.add(rp)
            cat_size += calc_path_size(p)
        grand_total += cat_size
        lines.append(f"â¢ {label}: {format_bytes(cat_size)}")

    lines.append(f"\nÅÄcznie do odzyskania (podglÄd): {format_bytes(grand_total)}")
    lines.append("Tryb podglÄdu â nic nie zostaÅo usuniÄte.")
    return "\n".join(lines)


def scan_cleanup_dialog(_item=None):
    summary = scan_cleanup_preview()
    show_message("Czyszczenie dysku â podglÄd (Skanuj)", summary, Gtk.MessageType.INFO)


def get_ufw_status():
    try:
        with open("/etc/ufw/ufw.conf", "r", encoding="utf-8") as f:
            for line in f:
                if line.strip().lower().startswith("enabled="):
                    return line.strip().split("=", 1)[1].strip().lower() == "yes"
        return False
    except Exception:
        return False


def has_theme_icon(icon_name):
    theme = Gtk.IconTheme.get_default()
    return bool(theme and theme.has_icon(icon_name))


def resolve_ufw_icon_name(enabled):
    preferred = "gufwczz" if enabled else "gufw"
    if has_theme_icon(preferred):
        return preferred, True
    fallback = "security-high" if enabled else "security-low"
    if has_theme_icon(fallback):
        return fallback, True
    return "dialog-information", False


def update_top_bar_label():
    if not indicator:
        return
    suffix = ""
    if state["flag_missing"] and state["code"]:
        suffix = f"  [{state['code']}]"
    indicator.set_label(
        f"CPU {state['cpu_total']:.0f}%  RAM {state['ram_percent']:.0f}%{suffix}",
        "CPU 100%  RAM 100%  [XX]",
    )


def refresh_firewall_status(_item=None):
    state["ufw_enabled"] = get_ufw_status()
    if firewall_status_item:
        dot = "ð¢" if state["ufw_enabled"] else "ð´"
        txt = "UFW: ON" if state["ufw_enabled"] else "UFW: OFF"
        firewall_status_item.set_label(f"{dot}  {txt}")
    if ufw_indicator:
        icon_name, icon_found = resolve_ufw_icon_name(state["ufw_enabled"])
        ufw_indicator.set_icon_full(
            icon_name,
            "UFW wÅÄczony" if state["ufw_enabled"] else "UFW wyÅÄczony",
        )
        if icon_found:
            ufw_indicator.set_label("", "")
        else:
            fallback_txt = "UFW: ON" if state["ufw_enabled"] else "UFW: OFF"
            ufw_indicator.set_label(fallback_txt, "UFW: OFF")


def restart_ufw(_item=None):
    pkexec = shutil.which("pkexec")
    ufw = shutil.which("ufw")

    if not pkexec or not ufw:
        show_message("BÅÄd", "Nie znaleziono pkexec lub ufw.", Gtk.MessageType.WARNING)
        return

    question = Gtk.MessageDialog(
        transient_for=None,
        modal=True,
        message_type=Gtk.MessageType.QUESTION,
        buttons=Gtk.ButtonsType.YES_NO,
        text="ZrestartowaÄ firewall (UFW)?",
    )
    question.format_secondary_text("PrzeÅaduje reguÅy zapory sieciowej UFW.")
    answer = question.run()
    question.destroy()

    if answer != Gtk.ResponseType.YES:
        return

    code, output = run_command([pkexec, ufw, "reload"], timeout=20)
    refresh_firewall_status()

    if code == 0:
        show_message("Firewall (UFW)", f"Zrestartowano UFW.\n{output}".strip())
    else:
        show_message(
            "Firewall (UFW)",
            output or "Nie udaÅo siÄ zrestartowaÄ UFW albo operacjÄ anulowano.",
            Gtk.MessageType.WARNING,
        )


def fetch_bytes(url, timeout=8, limit=300_000):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "vpn-country-indicator/1.0"},
    )

    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(limit + 1)

    if len(data) > limit:
        raise ValueError("OdpowiedÅº jest za duÅ¼a.")

    return data


def make_placeholder():
    path = CACHE_DIR / "unknown.svg"

    if not path.exists():
        path.write_text(
            """<svg xmlns="http://www.w3.org/2000/svg" width="36" height="24"
            viewBox="0 0 36 24">
            <rect width="36" height="24" rx="3" fill="#555"/>
            <circle cx="18" cy="12" r="7" fill="none"
            stroke="white" stroke-width="2"/>
            <path d="M18 5v14M11 12h14" stroke="white" stroke-width="1.5"/>
            </svg>""",
            encoding="utf-8",
        )

    return path


def get_tier_dot(value):
    if value < 25.0:
        return "ð¢"
    if value < 50.0:
        return "ðµ"
    if value < 75.0:
        return "ð¡"
    if value < 100.0:
        return "ð "
    return "ð´"


def get_process_cpu_dot(cpu_pct):
    if cpu_pct < 25.0:
        return "ð¢"
    if cpu_pct < 50.0:
        return "ðµ"
    if cpu_pct < 100.0:
        return "ð¡"
    if cpu_pct < 200.0:
        return "ð "
    return "ð´"


def build_country_flag_filename(code, country_name=""):
    safe_country = re.sub(r"[^A-Za-z0-9_-]+", "_", (country_name or "").strip()).strip("_")
    if safe_country:
        return f"{code.upper()}_{safe_country}.svg"
    return f"{code.upper()}.svg"


def get_flag_path(code, country_name=""):
    if not re.fullmatch(r"[A-Z]{2}", code or ""):
        return make_placeholder(), True

    key = code.upper()
    filename = build_country_flag_filename(key, country_name)
    path = FLAG_DIR / filename

    mapped = COUNTRY_FLAGS_MAP.get(key)
    if mapped and Path(mapped).exists():
        return Path(mapped), False

    if path.exists():
        COUNTRY_FLAGS_MAP[key] = str(path)
        save_config()
        return path, False

    try:
        data = fetch_bytes(f"https://flagcdn.com/{key.lower()}.svg")
        if b"<svg" not in data[:2000]:
            raise ValueError("Serwer nie zwrÃ³ciÅ pliku SVG.")

        temporary = path.with_suffix(".tmp")
        temporary.write_bytes(data)
        os.replace(temporary, path)

        COUNTRY_FLAGS_MAP[key] = str(path)
        save_config()
        return path, False
    except Exception:
        return make_placeholder(), True


def country_label(code, api_name):
    if code == "PL":
        return "PL â Polska"
    if code == "US":
        return "US â USA"

    return f"{code} â {api_name or 'kraj nierozpoznany'}"


def update_status():
    if not status_item:
        return

    if state["country"]:
        flag_note = " (brak flagi)" if state["flag_missing"] else ""
        status_item.set_label(f"{state['country']}{flag_note} | IP: {state['ip']}")
    else:
        status_item.set_label("Kraj/IP: sprawdzanieâ¦")


def show_message(title, text, kind=Gtk.MessageType.INFO):
    dialog = Gtk.MessageDialog(
        transient_for=None,
        modal=True,
        message_type=kind,
        buttons=Gtk.ButtonsType.OK,
        text=title,
    )
    dialog.format_secondary_text(text)
    dialog.run()
    dialog.destroy()


def run_command(args, timeout=8):
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        output = (result.stdout or "").strip()
        if result.stderr:
            output += ("\n" if output else "") + result.stderr.strip()

        return result.returncode, output

    except FileNotFoundError:
        return 127, f"Nie znaleziono polecenia: {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"Przekroczono limit czasu: {' '.join(args)}"


def flush_swap(_item=None):
    mem = sysmon.memory_info()
    if mem["swap_used"] <= 0:
        show_message("PamiÄÄ Swap", "Swap jest juÅ¼ pusty (0 MB uÅ¼ycia).")
        return

    if mem["ram_free"] < mem["swap_used"]:
        show_message(
            "PamiÄÄ Swap",
            f"Uwaga: wolnego RAM-u ({mem['ram_free'] / (1024**2):.0f} MB) "
            f"jest mniej niÅ¼ zajÄtego swapu ({mem['swap_used'] / (1024**2):.0f} MB).\n"
            "Zwolnienie swapu moÅ¼e spowolniÄ system lub zakoÅczyÄ ciÄÅ¼kie procesy (np. LLM).",
            Gtk.MessageType.WARNING,
        )

    pkexec = shutil.which("pkexec")
    swapoff = shutil.which("swapoff")
    swapon = shutil.which("swapon")
    if not pkexec or not swapoff or not swapon:
        show_message("BÅÄd", "Nie znaleziono pkexec, swapoff lub swapon.", Gtk.MessageType.WARNING)
        return

    question = Gtk.MessageDialog(
        transient_for=None,
        modal=True,
        message_type=Gtk.MessageType.QUESTION,
        buttons=Gtk.ButtonsType.YES_NO,
        text="ZwolniÄ pamiÄÄ Swap?",
    )
    question.format_secondary_text(
        "Wykonuje swapoff -a oraz swapon -a, przenoszÄc dane ze swapu z powrotem do RAM."
    )
    answer = question.run()
    question.destroy()

    if answer != Gtk.ResponseType.YES:
        return

    code, out = run_command([pkexec, "sh", "-c", f"{swapoff} -a && {swapon} -a"], timeout=60)
    GLib.idle_add(refresh_resource_monitor)
    if code == 0:
        show_message("PamiÄÄ Swap", "Zwolniono swap i ponownie go aktywowano.")
    else:
        show_message("PamiÄÄ Swap", out or "Nie udaÅo siÄ zwolniÄ swapu.", Gtk.MessageType.WARNING)


def network_diagnostics(_item):
    lines = ["=== UsÅugi ==="]

    for service in ("NetworkManager", "systemd-resolved"):
        _, output = run_command(["systemctl", "is-active", service])
        lines.append(f"{service}: {output or 'brak wyniku'}")

    lines.append("\n=== Aktywne poÅÄczenia VPN ===")
    _, active = run_command([
        "nmcli", "-t", "-f", "TYPE,NAME,DEVICE",
        "connection", "show", "--active",
    ])

    vpn_lines = []
    vpn_devices = []

    for line in active.splitlines():
        parts = line.split(":")
        connection_type = parts[0].lower() if parts else ""

        if connection_type in ("vpn", "wireguard"):
            vpn_lines.append(line)

            device = parts[-1].strip()
            if device and device != "--":
                vpn_devices.append(device)

    lines.append(
        "\n".join(vpn_lines)
        if vpn_lines
        else "Nie wykryto VPN w NetworkManagerze."
    )

    _, links = run_command(["ip", "-brief", "link"])
    tunnel_lines = []

    for line in links.splitlines():
        fields = line.split()
        if not fields:
            continue

        device_name = fields[0]
        looks_like_tunnel = device_name.startswith(("tun", "tap", "wg", "ppp"))
        listed_as_vpn_device = device_name in vpn_devices

        if looks_like_tunnel or listed_as_vpn_device:
            tunnel_lines.append(line)

    lines.append("\nInterfejsy tunelowe:")
    lines.append("\n".join(tunnel_lines) if tunnel_lines else "Nie wykryto.")

    _, route = run_command(["ip", "route", "get", "1.1.1.1"])
    lines.append(f"\nTrasa do 1.1.1.1: {route or 'brak wyniku'}")

    ping_code, _ = run_command(["ping", "-c", "1", "-W", "2", "1.1.1.1"])
    lines.append(
        "Ping 1.1.1.1: "
        + (
            "odpowiada"
            if ping_code == 0
            else "brak odpowiedzi; ping moÅ¼e byÄ blokowany"
        )
    )

    dns_code, _ = run_command(["getent", "ahosts", "example.com"])
    lines.append(
        "DNS example.com: " + ("dziaÅa" if dns_code == 0 else "nie dziaÅa")
    )

    show_message("Diagnostyka sieci", "\n".join(lines))


def reconnect_wifi(_item):
    _, devices = run_command([
        "nmcli", "-t", "-f", "DEVICE,TYPE", "device", "status",
    ])

    wifi_device = None

    for line in devices.splitlines():
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] == "wifi":
            wifi_device = parts[0]
            break

    if not wifi_device:
        show_message(
            "Wi-Fi",
            "Nie wykryto karty Wi-Fi zarzÄdzanej przez NetworkManager.",
        )
        return

    run_command(["nmcli", "radio", "wifi", "on"])
    run_command(["nmcli", "device", "disconnect", wifi_device])

    code, output = run_command(
        ["nmcli", "device", "connect", wifi_device],
        timeout=20,
    )

    if code == 0:
        show_message("Wi-Fi", f"PoÅÄczono ponownie przez {wifi_device}.\n{output}")
    else:
        show_message(
            "Wi-Fi",
            f"Nie udaÅo siÄ poÅÄczyÄ przez {wifi_device}.\n{output}",
            Gtk.MessageType.WARNING,
        )


def restart_service(service):
    pkexec = shutil.which("pkexec")
    systemctl = shutil.which("systemctl")

    if not pkexec or not systemctl:
        show_message("BÅÄd", "Nie znaleziono pkexec lub systemctl.")
        return

    question = Gtk.MessageDialog(
        transient_for=None,
        modal=True,
        message_type=Gtk.MessageType.WARNING,
        buttons=Gtk.ButtonsType.YES_NO,
        text=f"ZrestartowaÄ usÅugÄ {service}?",
    )
    question.format_secondary_text(
        "Restart NetworkManagera moÅ¼e na chwilÄ rozÅÄczyÄ internet "
        "i wpÅynÄÄ na Waydroida lub Multipassa."
    )

    answer = question.run()
    question.destroy()

    if answer != Gtk.ResponseType.YES:
        return

    code, output = run_command(
        [pkexec, systemctl, "restart", service],
        timeout=30,
    )

    if code == 0:
        show_message("UsÅuga", f"Zrestartowano: {service}")
    else:
        show_message(
            "BÅÄd",
            output or "Operacja zostaÅa anulowana albo nie powiodÅa siÄ.",
            Gtk.MessageType.WARNING,
        )


def control_monitored_service(service, action):
    pkexec = shutil.which("pkexec")
    systemctl = shutil.which("systemctl")

    if not pkexec or not systemctl:
        show_message("BÅÄd", "Nie znaleziono pkexec lub systemctl.")
        return

    code, output = run_command(
        [pkexec, systemctl, action, service],
        timeout=30,
    )

    if code == 0:
        show_message("UsÅuga", f"Wykonano '{action}' dla: {service}")
    else:
        show_message(
            "BÅÄd",
            output or f"Nie udaÅo siÄ wykonaÄ '{action}' dla {service}.",
            Gtk.MessageType.WARNING,
        )

    refresh_services_menu()


def refresh_services_menu():
    if not services_menu:
        return

    for child in services_menu.get_children():
        services_menu.remove(child)

    if not MONITORED_SERVICES:
        empty = Gtk.MenuItem(label="Brak skonfigurowanych usÅug")
        empty.set_sensitive(False)
        services_menu.append(empty)
        services_menu.show_all()
        return

    for service in MONITORED_SERVICES:
        code, status_out = run_command(["systemctl", "is-active", service], timeout=4)
        active_text = status_out.splitlines()[0] if status_out else "unknown"
        is_active = (code == 0 and active_text == "active")
        dot = "ð¢" if is_active else "âª"

        row = Gtk.MenuItem(label=f"{dot}  {service} ({active_text})")
        sub = Gtk.Menu()

        item_stop = Gtk.MenuItem(label="Zatrzymaj (stop)")
        item_stop.set_sensitive(is_active)
        item_stop.connect(
            "activate",
            lambda _w, s=service: control_monitored_service(s, "stop"),
        )
        sub.append(item_stop)

        item_start = Gtk.MenuItem(label="Uruchom (start)")
        item_start.set_sensitive(not is_active)
        item_start.connect(
            "activate",
            lambda _w, s=service: control_monitored_service(s, "start"),
        )
        sub.append(item_start)

        item_restart = Gtk.MenuItem(label="Restartuj (restart)")
        item_restart.set_sensitive(is_active)
        item_restart.connect(
            "activate",
            lambda _w, s=service: control_monitored_service(s, "restart"),
        )
        sub.append(item_restart)

        item_disable = Gtk.MenuItem(label="WyÅÄcz autostart (disable)")
        item_disable.connect(
            "activate",
            lambda _w, s=service: control_monitored_service(s, "disable"),
        )
        sub.append(item_disable)

        item_enable = Gtk.MenuItem(label="WÅÄcz autostart (enable)")
        item_enable.connect(
            "activate",
            lambda _w, s=service: control_monitored_service(s, "enable"),
        )
        sub.append(item_enable)

        row.set_submenu(sub)
        services_menu.append(row)

    services_menu.show_all()


def parse_autostart_file(desktop_path):
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    try:
        parser.read(desktop_path, encoding="utf-8")
    except Exception:
        return None

    if not parser.has_section("Desktop Entry"):
        return None

    section = parser["Desktop Entry"]
    name = section.get("Name") or desktop_path.stem
    raw_exec = section.get("Exec", "").strip()
    clean_exec = re.sub(r"\s+%[fFuUdDnNickvm]", "", raw_exec).strip()
    hidden = section.get("Hidden", "false").strip().lower() == "true"
    gnome_enabled = section.get("X-GNOME-Autostart-enabled", "true").strip().lower()
    enabled = (not hidden) and (gnome_enabled != "false")

    return {
        "path": desktop_path,
        "name": name,
        "exec": clean_exec,
        "enabled": enabled,
    }


def search_desktop_entries(query):
    needle = (query or "").strip().lower()
    if not needle:
        return []

    existing_dirs = [str(d) for d in DESKTOP_SEARCH_DIRS if d.exists()]
    if not existing_dirs:
        return []

    cmd = ["grep", "-rnli", needle, *existing_dirs]
    _, output = run_command(cmd, timeout=8)

    matched_paths = []
    seen = set()
    for line in output.splitlines():
        p = Path(line.strip())
        if p.suffix == ".desktop" and p.exists() and str(p) not in seen:
            seen.add(str(p))
            matched_paths.append(p)

    results = []
    for p in matched_paths[:40]:
        parsed = parse_autostart_file(p)
        if parsed and parsed["exec"]:
            results.append(parsed)
    return results


def set_autostart_enabled(desktop_path, enable):
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    try:
        parser.read(desktop_path, encoding="utf-8")
        if not parser.has_section("Desktop Entry"):
            parser.add_section("Desktop Entry")

        section = parser["Desktop Entry"]
        section["Hidden"] = "false" if enable else "true"
        section["X-GNOME-Autostart-enabled"] = "true" if enable else "false"

        with open(desktop_path, "w", encoding="utf-8") as handle:
            parser.write(handle, space_around_delimiters=False)

        refresh_autostart_menu()
    except Exception as err:
        show_message(
            "Autostart",
            f"Nie udaÅo siÄ zmieniÄ stanu {desktop_path.name}:\n{err}",
            Gtk.MessageType.WARNING,
        )


def add_autostart_dialog(_item=None):
    AUTOSTART_DIR.mkdir(parents=True, exist_ok=True)

    dialog = Gtk.Dialog(
        title="Dodaj aplikacjÄ do autostartu",
        transient_for=None,
        modal=True,
    )
    dialog.add_button("Anuluj", Gtk.ResponseType.CANCEL)
    save_btn = dialog.add_button("Zapisz", Gtk.ResponseType.OK)
    save_btn.get_style_context().add_class("suggested-action")
    dialog.set_default_size(520, 360)

    content = dialog.get_content_area()
    content.set_spacing(8)
    content.set_margin_top(12)
    content.set_margin_bottom(12)
    content.set_margin_start(12)
    content.set_margin_end(12)

    search_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
    ent_search = Gtk.Entry(placeholder_text="Szukaj w .desktop (np. firefox, calculatorâ¦)")
    btn_search = Gtk.Button(label="Szukaj .desktop")
    search_box.pack_start(ent_search, True, True, 0)
    search_box.pack_start(btn_search, False, False, 0)

    store = Gtk.ListStore(str, str, str)
    tree = Gtk.TreeView(model=store)
    tree.set_headers_visible(True)
    for idx, title in enumerate(("Aplikacja", "Polecenie", "Plik .desktop")):
        col = Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=idx)
        col.set_resizable(True)
        col.set_expand(idx == 1)
        tree.append_column(col)

    scroller = Gtk.ScrolledWindow()
    scroller.set_min_content_height(110)
    scroller.add(tree)

    grid = Gtk.Grid(column_spacing=8, row_spacing=8)

    lbl_slug = Gtk.Label(label="Nazwa pliku (.desktop):", xalign=0)
    ent_slug = Gtk.Entry()

    lbl_name = Gtk.Label(label="Nazwa aplikacji:", xalign=0)
    ent_name = Gtk.Entry()

    lbl_exec = Gtk.Label(label="Polecenie / ÅcieÅ¼ka:", xalign=0)
    exec_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
    ent_exec = Gtk.Entry()
    btn_browse = Gtk.Button(label="PrzeglÄdajâ¦")

    def run_search(_w=None):
        store.clear()
        matches = search_desktop_entries(ent_search.get_text())
        for item_data in matches:
            store.append([item_data["name"], item_data["exec"], str(item_data["path"])])

    def on_row_selected(selection):
        model, tree_iter = selection.get_selected()
        if not tree_iter:
            return
        app_name, app_exec, desktop_file_str = model[tree_iter]
        desktop_file = Path(desktop_file_str)
        ent_name.set_text(app_name)
        ent_exec.set_text(app_exec)
        ent_slug.set_text(desktop_file.stem)

    def on_browse(_btn):
        chooser = Gtk.FileChooserDialog(
            title="Wybierz program, skrypt lub plik .desktop",
            transient_for=dialog,
            action=Gtk.FileChooserAction.OPEN,
        )
        chooser.add_button("Anuluj", Gtk.ResponseType.CANCEL)
        chooser.add_button("Wybierz", Gtk.ResponseType.OK)
        if chooser.run() == Gtk.ResponseType.OK:
            chosen = chooser.get_filename()
            if chosen:
                chosen_path = Path(chosen)
                if chosen_path.suffix == ".desktop":
                    parsed = parse_autostart_file(chosen_path)
                    if parsed and parsed["exec"]:
                        ent_slug.set_text(chosen_path.stem)
                        ent_name.set_text(parsed["name"])
                        ent_exec.set_text(parsed["exec"])
                else:
                    ent_exec.set_text(chosen)
        chooser.destroy()

    btn_search.connect("clicked", run_search)
    ent_search.connect("activate", run_search)
    tree.get_selection().connect("changed", on_row_selected)
    btn_browse.connect("clicked", on_browse)

    exec_box.pack_start(ent_exec, True, True, 0)
    exec_box.pack_start(btn_browse, False, False, 0)

    grid.attach(lbl_slug, 0, 0, 1, 1)
    grid.attach(ent_slug, 1, 0, 1, 1)
    grid.attach(lbl_name, 0, 1, 1, 1)
    grid.attach(ent_name, 1, 1, 1, 1)
    grid.attach(lbl_exec, 0, 2, 1, 1)
    grid.attach(exec_box, 1, 2, 1, 1)

    ent_slug.set_hexpand(True)
    ent_name.set_hexpand(True)
    exec_box.set_hexpand(True)

    content.pack_start(search_box, False, False, 0)
    content.pack_start(scroller, True, True, 0)
    content.pack_start(grid, False, False, 0)
    dialog.show_all()

    response = dialog.run()
    raw_slug = ent_slug.get_text().strip()
    raw_name = ent_name.get_text().strip()
    raw_exec = ent_exec.get_text().strip()
    dialog.destroy()

    if response != Gtk.ResponseType.OK:
        return

    if not raw_exec:
        show_message("Autostart", "Podaj polecenie lub ÅcieÅ¼kÄ programu.", Gtk.MessageType.WARNING)
        return

    base_name = raw_slug or raw_name or Path(raw_exec.split()[0]).stem
    safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", base_name).strip("-")
    if not safe_slug:
        safe_slug = "custom-app"
    if not safe_slug.endswith(".desktop"):
        safe_slug += ".desktop"

    display_name = raw_name or Path(safe_slug).stem
    target_path = AUTOSTART_DIR / safe_slug

    desktop_content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        f"Name={display_name}\n"
        f"Exec={raw_exec}\n"
        "Hidden=false\n"
        "X-GNOME-Autostart-enabled=true\n"
    )

    try:
        target_path.write_text(desktop_content, encoding="utf-8")
        refresh_autostart_menu()
        show_message("Autostart", f"Zapisano wpis:\n{target_path}")
    except Exception as err:
        show_message("Autostart", f"Nie udaÅo siÄ zapisaÄ pliku:\n{err}", Gtk.MessageType.WARNING)


def open_autostart_folder(_item=None):
    AUTOSTART_DIR.mkdir(parents=True, exist_ok=True)
    run_command(["xdg-open", str(AUTOSTART_DIR)], timeout=5)


def create_backup_now(_item=None):
    save_config()
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    dest_dir = BACKUP_ROOT / f"backup_{stamp}"
    dest_autostart = dest_dir / "autostart"

    try:
        dest_autostart.mkdir(parents=True, exist_ok=True)
        shutil.copy2(CONFIG_FILE, dest_dir / "config.json")

        copied_count = 0
        if AUTOSTART_DIR.exists():
            for desktop_file in AUTOSTART_DIR.glob("*.desktop"):
                shutil.copy2(desktop_file, dest_autostart / desktop_file.name)
                copied_count += 1

        show_message(
            "Backup autostart",
            f"Utworzono backup:\n{dest_dir}\n\n"
            f"ZawartoÅÄ kopii:\n"
            f"â¢ autostart/*.desktop ({copied_count} wpisÃ³w)\n"
            f"â¢ config.json",
        )
    except Exception as err:
        show_message(
            "Backup autostart",
            f"Nie udaÅo siÄ utworzyÄ backupu:\n{err}",
            Gtk.MessageType.WARNING,
        )


def get_latest_backup_dir():
    if not BACKUP_ROOT.exists():
        return None
    candidates = [p for p in BACKUP_ROOT.iterdir() if p.is_dir() and p.name.startswith("backup_")]
    if not candidates:
        return None
    return sorted(candidates, key=lambda p: p.name, reverse=True)[0]


def restore_latest_backup(_item=None):
    latest = get_latest_backup_dir()
    if not latest:
        show_message("Backup autostart", "Nie znaleziono Å¼adnego backupu.", Gtk.MessageType.INFO)
        return

    question = Gtk.MessageDialog(
        transient_for=None,
        modal=True,
        message_type=Gtk.MessageType.QUESTION,
        buttons=Gtk.ButtonsType.YES_NO,
        text="PrzywrÃ³ciÄ najnowszy backup?",
    )
    question.format_secondary_text(
        f"Å¹rÃ³dÅo: {latest}\n"
        "PrzywrÃ³ci pliki autostartu (*.desktop) do ~/.config/autostart oraz config.json."
    )
    answer = question.run()
    question.destroy()

    if answer != Gtk.ResponseType.YES:
        return

    try:
        backup_cfg = latest / "config.json"
        if backup_cfg.exists():
            shutil.copy2(backup_cfg, CONFIG_FILE)
            load_config()

        restored_autostart = 0
        backup_autostart = latest / "autostart"
        if backup_autostart.exists():
            AUTOSTART_DIR.mkdir(parents=True, exist_ok=True)
            for desktop_file in backup_autostart.glob("*.desktop"):
                shutil.copy2(desktop_file, AUTOSTART_DIR / desktop_file.name)
                restored_autostart += 1

        refresh_services_menu()
        refresh_autostart_menu()
        show_message(
            "Backup autostart",
            f"PrzywrÃ³cono backup z:\n{latest}\n"
            f"PrzywrÃ³conych wpisÃ³w autostartu: {restored_autostart}",
        )
    except Exception as err:
        show_message(
            "Backup autostart",
            f"BÅÄd podczas przywracania backupu:\n{err}",
            Gtk.MessageType.WARNING,
        )


def open_backups_folder(_item=None):
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    run_command(["xdg-open", str(BACKUP_ROOT)], timeout=5)


def refresh_autostart_menu():
    if not autostart_menu:
        return

    for child in autostart_menu.get_children():
        autostart_menu.remove(child)

    add_item = Gtk.MenuItem(label="â  Dodaj aplikacjÄ do autostartuâ¦")
    add_item.connect("activate", add_autostart_dialog)
    autostart_menu.append(add_item)

    open_item = Gtk.MenuItem(label="ð  OtwÃ³rz folder ~/.config/autostart")
    open_item.connect("activate", open_autostart_folder)
    autostart_menu.append(open_item)

    backup_sub_item = Gtk.MenuItem(label="Backup autostart")
    backup_sub_menu = Gtk.Menu()

    item_backup_now = Gtk.MenuItem(label="UtwÃ³rz backup teraz")
    item_backup_now.connect("activate", create_backup_now)
    backup_sub_menu.append(item_backup_now)

    item_restore_latest = Gtk.MenuItem(label="PrzywrÃ³Ä najnowszy backup")
    item_restore_latest.connect("activate", restore_latest_backup)
    backup_sub_menu.append(item_restore_latest)

    item_open_backups = Gtk.MenuItem(label="OtwÃ³rz folder backupÃ³w")
    item_open_backups.connect("activate", open_backups_folder)
    backup_sub_menu.append(item_open_backups)

    backup_sub_item.set_submenu(backup_sub_menu)
    autostart_menu.append(backup_sub_item)

    autostart_menu.append(Gtk.SeparatorMenuItem())

    if not AUTOSTART_DIR.exists():
        empty = Gtk.MenuItem(label="Brak katalogu ~/.config/autostart")
        empty.set_sensitive(False)
        autostart_menu.append(empty)
        autostart_menu.show_all()
        return

    desktop_files = sorted(AUTOSTART_DIR.glob("*.desktop"))
    if not desktop_files:
        empty = Gtk.MenuItem(label="Brak aplikacji w autostartcie")
        empty.set_sensitive(False)
        autostart_menu.append(empty)
        autostart_menu.show_all()
        return

    for path in desktop_files:
        info = parse_autostart_file(path)
        if not info:
            continue

        dot = "ð¢" if info["enabled"] else "âª"
        status_txt = "wÅÄczony" if info["enabled"] else "wyÅÄczony"
        row = Gtk.MenuItem(label=f"{dot}  {info['name']} ({status_txt})")

        sub = Gtk.Menu()
        item_on = Gtk.MenuItem(label="WÅÄcz przy starcie")
        item_on.set_sensitive(not info["enabled"])
        item_on.connect(
            "activate",
            lambda _w, p=path: set_autostart_enabled(p, True),
        )
        sub.append(item_on)

        item_off = Gtk.MenuItem(label="WyÅÄcz przy starcie")
        item_off.set_sensitive(info["enabled"])
        item_off.connect(
            "activate",
            lambda _w, p=path: set_autostart_enabled(p, False),
        )
        sub.append(item_off)

        row.set_submenu(sub)
        autostart_menu.append(row)

    autostart_menu.show_all()


def refresh_disks_menu():
    if not disk_menu:
        return

    for child in disk_menu.get_children():
        disk_menu.remove(child)

    cleanup_item = Gtk.MenuItem(label="ð§¹  Czyszczenie dysku")
    cleanup_sub = Gtk.Menu()
    scan_item = Gtk.MenuItem(label="ð  Skanuj (podglÄd)")
    scan_item.connect("activate", scan_cleanup_dialog)
    cleanup_sub.append(scan_item)
    cleanup_item.set_submenu(cleanup_sub)
    disk_menu.append(cleanup_item)
    disk_menu.append(Gtk.SeparatorMenuItem())

    entries = sysmon.disk_partitions()

    if not entries:
        item = Gtk.MenuItem(label="Brak dostÄpnych partycji")
        item.set_sensitive(False)
        disk_menu.append(item)
    else:
        for part in entries:
            dot = get_tier_dot(part["percent"])
            label = (
                f"{dot}  {part['mountpoint']} â "
                f"{part['used_gb']:.1f} / {part['total_gb']:.1f} GB ({part['percent']:.0f}%)"
            )
            item = Gtk.MenuItem(label=label)
            item.set_sensitive(False)
            disk_menu.append(item)

    disk_menu.show_all()


def send_process_signal(pid, name, action_label, sig):
    if not pid:
        return

    try:
        sysmon.send_signal(pid, sig)
        GLib.idle_add(refresh_resource_monitor)
    except ProcessLookupError:
        show_message(
            "Proces",
            f"Proces {name} (PID {pid}) juÅ¼ nie istnieje.",
            Gtk.MessageType.INFO,
        )
    except PermissionError:
        show_message(
            "Brak uprawnieÅ",
            f"Nie moÅ¼na wykonaÄ akcji '{action_label}' dla {name} (PID {pid}).",
            Gtk.MessageType.WARNING,
        )
    except Exception as err:
        show_message(
            "BÅÄd",
            f"Nie udaÅo siÄ wykonaÄ '{action_label}' dla PID {pid}:\n{err}",
            Gtk.MessageType.WARNING,
        )


def finish_check(result):
    state["busy"] = False

    if result["kind"] == "error":
        if state["country"]:
            update_status()
        else:
            status_item.set_label("Kraj/IP: bÅÄd sprawdzania")
        return False

    if result["kind"] == "same":
        update_status()
        return False

    state["ip"] = result["ip"]
    state["country"] = result["country"]
    state["code"] = result["code"]
    state["icon"] = result["icon"]
    state["flag_missing"] = result["flag_missing"]

    indicator.set_icon_full(
        str(state["icon"]),
        f"{state['country']} â publiczny adres IP {state['ip']}",
    )
    update_top_bar_label()
    update_status()

    return False


def check_worker():
    try:
        ip_text = fetch_bytes(
            "https://api64.ipify.org",
            timeout=8,
        ).decode("ascii").strip()

        ipaddress.ip_address(ip_text)

        if ip_text == state["ip"]:
            result = {"kind": "same"}
        else:
            geo_data = fetch_bytes(
                f"https://ipapi.co/{ip_text}/json/",
                timeout=8,
            )
            data = json.loads(geo_data.decode("utf-8"))

            code = (data.get("country_code") or "").upper()
            if not re.fullmatch(r"[A-Z]{2}", code):
                raise ValueError("Nie udaÅo siÄ odczytaÄ kodu kraju.")

            country_name = data.get("country_name") or ""
            flag_path, flag_missing = get_flag_path(code, country_name)

            result = {
                "kind": "changed",
                "ip": ip_text,
                "country": country_label(code, country_name),
                "code": code,
                "icon": flag_path,
                "flag_missing": flag_missing,
            }

    except Exception as error:
        result = {
            "kind": "error",
            "message": str(error),
        }

    GLib.idle_add(finish_check, result)
    return False


def start_check(_item=None):
    if state["busy"]:
        return

    state["busy"] = True
    threading.Thread(target=check_worker, daemon=True).start()


def periodic_check():
    start_check()
    return True


def refresh_resource_monitor():
    if not indicator:
        return True

    state["cpu_total"] = sysmon.cpu_percent()
    memory = sysmon.memory_info()
    state["ram_percent"] = memory["ram_percent"]
    state["swap_percent"] = memory["swap_percent"]

    update_top_bar_label()
    refresh_firewall_status()

    if memory_summary_item:
        ram_dot = get_tier_dot(memory["ram_percent"])
        swap_dot = get_tier_dot(memory["swap_percent"])
        ram_used_gb = memory["ram_used"] / (1024 ** 3)
        ram_tot_gb = memory["ram_total"] / (1024 ** 3)
        swap_used_mb = memory["swap_used"] / (1024 ** 2)
        swap_tot_mb = memory["swap_total"] / (1024 ** 2)
        memory_summary_item.set_label(
            f"{ram_dot} RAM: {ram_used_gb:.1f}/{ram_tot_gb:.1f} GB ({memory['ram_percent']:.0f}%)  |  "
            f"{swap_dot} Swap: {swap_used_mb:.0f}/{swap_tot_mb:.0f} MB ({memory['swap_percent']:.0f}%)"
        )

    by_cpu, by_ram, by_swap = sysmon.top_processes(limit=5)
    cores = sysmon.cpu_count

    for index, proc in enumerate(by_cpu):
        entry = resource_rows.get(f"cpu_{index}")
        if not entry:
            continue
        entry["pid"] = proc["pid"]
        entry["name"] = proc["name"]
        dot = get_process_cpu_dot(proc["cpu"])
        entry["item"].set_label(
            f'{dot}  {proc["cpu"]:5.1f}%/{cores} rdzeni  {proc["name"]} (PID {proc["pid"]})'
        )

    for index, proc in enumerate(by_ram):
        entry = resource_rows.get(f"ram_{index}")
        if not entry:
            continue
        entry["pid"] = proc["pid"]
        entry["name"] = proc["name"]
        dot = get_tier_dot(proc["ram_pct"])
        entry["item"].set_label(
            f'{dot}  {proc["ram_mb"]:6.0f} MB ({proc["ram_pct"]:4.1f}%)  {proc["name"]} (PID {proc["pid"]})'
        )

    for index in range(5):
        if index >= len(swap_rows):
            break
        row_item = swap_rows[index]
        if index < len(by_swap):
            sproc = by_swap[index]
            sdot = get_tier_dot(sproc["swap_pct"])
            row_item.set_label(
                f'{sdot}  {sproc["swap_mb"]:6.0f} MB ({sproc["swap_pct"]:4.1f}%)  {sproc["name"]} (PID {sproc["pid"]})'
            )
            row_item.show()
        else:
            row_item.set_label("âª  Brak procesÃ³w uÅ¼ywajÄcych Swap")
            row_item.set_visible(index == 0)

    return True


def periodic_extras():
    refresh_disks_menu()
    refresh_services_menu()
    refresh_autostart_menu()
    refresh_firewall_status()
    return True


def make_action_item(label, icon_name, entry, sig):
    item = Gtk.MenuItem()
    box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
    img = Gtk.Image.new_from_icon_name(icon_name, Gtk.IconSize.MENU)
    lbl = Gtk.Label(label=label, xalign=0)
    box.pack_start(img, False, False, 0)
    box.pack_start(lbl, True, True, 0)
    item.add(box)
    item.connect(
        "activate",
        lambda _w: send_process_signal(entry["pid"], entry["name"], label, sig),
    )
    return item


def build_process_row(key):
    item = Gtk.MenuItem(label="ð¢  Zbieranie danychâ¦")

    entry = {
        "item": item,
        "pid": None,
        "name": "",
    }

    action_menu = Gtk.Menu()
    action_menu.append(make_action_item("Pause (SIGSTOP)", "media-playback-pause", entry, signal.SIGSTOP))
    action_menu.append(make_action_item("Resume (SIGCONT)", "media-playback-start", entry, signal.SIGCONT))
    action_menu.append(make_action_item("Stop (SIGTERM)", "process-stop", entry, signal.SIGTERM))
    action_menu.append(make_action_item("Kill (SIGKILL)", "window-close", entry, signal.SIGKILL))

    item.set_submenu(action_menu)
    resource_rows[key] = entry
    return item


def build_firewall_menu():
    global firewall_status_item

    firewall_menu = Gtk.Menu()

    firewall_status_item = Gtk.MenuItem(label="UFW: sprawdzanieâ¦")
    firewall_status_item.set_sensitive(False)
    firewall_menu.append(firewall_status_item)

    item_fw_refresh = Gtk.MenuItem(label="OdÅwieÅ¼")
    item_fw_refresh.connect("activate", refresh_firewall_status)
    firewall_menu.append(item_fw_refresh)

    item_fw_restart = Gtk.MenuItem(label="Restartuj UFW")
    item_fw_restart.connect("activate", restart_ufw)
    firewall_menu.append(item_fw_restart)

    return firewall_menu


def build_menu():
    global status_item, memory_summary_item, swap_rows, disk_menu, services_menu, autostart_menu

    menu = Gtk.Menu()

    status_item = Gtk.MenuItem(label="Kraj/IP: sprawdzanieâ¦")
    status_item.set_sensitive(False)
    menu.append(status_item)

    item_check = Gtk.MenuItem(label="SprawdÅº teraz")
    item_check.connect("activate", start_check)
    menu.append(item_check)

    network_item = Gtk.MenuItem(label="SieÄ")
    network_menu = Gtk.Menu()

    item_diag = Gtk.MenuItem(label="Diagnostyka sieci")
    item_diag.connect("activate", network_diagnostics)
    network_menu.append(item_diag)

    item_wifi = Gtk.MenuItem(label="PoÅÄcz ponownie Wi-Fi")
    item_wifi.connect("activate", reconnect_wifi)
    network_menu.append(item_wifi)

    item_dns = Gtk.MenuItem(label="Restartuj DNS")
    item_dns.connect(
        "activate",
        lambda _item: restart_service("systemd-resolved"),
    )
    network_menu.append(item_dns)

    item_nm = Gtk.MenuItem(label="Restartuj NetworkManager")
    item_nm.connect(
        "activate",
        lambda _item: restart_service("NetworkManager"),
    )
    network_menu.append(item_nm)

    firewall_item = Gtk.MenuItem(label="Firewall")
    firewall_item.set_submenu(build_firewall_menu())
    network_menu.append(firewall_item)

    network_item.set_submenu(network_menu)
    menu.append(network_item)

    resource_item = Gtk.MenuItem(label="Monitor CPU / RAM")
    resource_menu = Gtk.Menu()

    memory_summary_item = Gtk.MenuItem(label="RAM: â  |  Swap: â")
    memory_summary_item.set_sensitive(False)
    resource_menu.append(memory_summary_item)

    item_flush_swap = Gtk.MenuItem(label="â»ï¸  Zwolnij Swap (swapoff / swapon)")
    item_flush_swap.connect("activate", flush_swap)
    resource_menu.append(item_flush_swap)

    resource_menu.append(Gtk.SeparatorMenuItem())

    cpu_heading = Gtk.MenuItem(label=f"NajwiÄksze uÅ¼ycie CPU (rdzeni: {sysmon.cpu_count})")
    cpu_heading.set_sensitive(False)
    resource_menu.append(cpu_heading)

    for index in range(5):
        resource_menu.append(build_process_row(f"cpu_{index}"))

    ram_heading = Gtk.MenuItem(label="NajwiÄksze uÅ¼ycie RAM")
    ram_heading.set_sensitive(False)
    resource_menu.append(ram_heading)

    for index in range(5):
        resource_menu.append(build_process_row(f"ram_{index}"))

    swap_heading = Gtk.MenuItem(label="NajwiÄksze uÅ¼ycie Swap")
    swap_heading.set_sensitive(False)
    resource_menu.append(swap_heading)

    swap_rows = []
    for _ in range(5):
        srow = Gtk.MenuItem(label="âª  Zbieranie danych Swapâ¦")
        srow.set_sensitive(False)
        resource_menu.append(srow)
        swap_rows.append(srow)

    resource_item.set_submenu(resource_menu)
    menu.append(resource_item)

    disk_item = Gtk.MenuItem(label="Dyski")
    disk_menu = Gtk.Menu()
    disk_item.set_submenu(disk_menu)
    menu.append(disk_item)

    services_item = Gtk.MenuItem(label="UsÅugi")
    services_menu = Gtk.Menu()
    services_item.set_submenu(services_menu)
    menu.append(services_item)

    autostart_item = Gtk.MenuItem(label="Autostart")
    autostart_menu = Gtk.Menu()
    autostart_item.set_submenu(autostart_menu)
    menu.append(autostart_item)

    item_quit = Gtk.MenuItem(label="WyjÅcie")
    item_quit.connect("activate", Gtk.main_quit)
    menu.append(item_quit)

    refresh_disks_menu()
    refresh_services_menu()
    refresh_autostart_menu()
    refresh_firewall_status()

    menu.show_all()
    return menu


def build_ufw_indicator_menu():
    menu = Gtk.Menu()

    item_fw_refresh = Gtk.MenuItem(label="OdÅwieÅ¼ status UFW")
    item_fw_refresh.connect("activate", refresh_firewall_status)
    menu.append(item_fw_refresh)

    item_fw_restart = Gtk.MenuItem(label="Restartuj UFW")
    item_fw_restart.connect("activate", restart_ufw)
    menu.append(item_fw_restart)

    menu.show_all()
    return menu


def main():
    global indicator, ufw_indicator

    load_config()
    save_config()

    placeholder = make_placeholder()

    indicator = AyatanaAppIndicator3.Indicator.new(
        APP_ID,
        str(placeholder),
        AyatanaAppIndicator3.IndicatorCategory.SYSTEM_SERVICES,
    )
    indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
    indicator.set_menu(build_menu())

    state["ufw_enabled"] = get_ufw_status()
    ufw_icon, _ = resolve_ufw_icon_name(state["ufw_enabled"])
    ufw_indicator = AyatanaAppIndicator3.Indicator.new(
        UFW_APP_ID,
        ufw_icon,
        AyatanaAppIndicator3.IndicatorCategory.SYSTEM_SERVICES,
    )
    ufw_indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
    ufw_indicator.set_menu(build_ufw_indicator_menu())
    refresh_firewall_status()

    start_check()
    GLib.timeout_add_seconds(CHECK_INTERVAL_SECONDS, periodic_check)

    sysmon.cpu_percent()
    sysmon.sample_processes_baseline()

    GLib.timeout_add_seconds(2, refresh_resource_monitor)
    GLib.timeout_add_seconds(15, periodic_extras)

    Gtk.main()


if __name__ == "__main__":
    main()
