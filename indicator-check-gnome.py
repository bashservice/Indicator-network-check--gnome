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
import socket
import subprocess
import threading
import urllib.request
from collections import Counter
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

DEFAULT_UFW_PROFILES = {
    "Dom": {
        "incoming": "deny",
        "outgoing": "allow",
        "rules": [],
        "remove_rules": [],
    },
    "Biuro": {
        "incoming": "deny",
        "outgoing": "allow",
        "rules": [],
        "remove_rules": [],
    },
    "Publiczny": {
        "incoming": "deny",
        "outgoing": "allow",
        "rules": [],
        "remove_rules": [],
    },
}

KNOWN_PORTS = {
    53: "dns",
    80: "http",
    123: "ntp",
    443: "https",
    3310: "clamd",
    5353: "mdns",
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
            mountpoint = mountpoint.replace("\040", " ")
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
NET_STATE_FILE = CONFIG_DIR / "net_usage.json"
NET_LOG_FILE = CONFIG_DIR / "net_usage.log"
BACKUP_ROOT = CONFIG_DIR / "backups"
AUTOSTART_DIR = Path.home() / ".config" / "autostart"

FLAG_DIR.mkdir(parents=True, exist_ok=True)
CONFIG_DIR.mkdir(parents=True, exist_ok=True)
BACKUP_ROOT.mkdir(parents=True, exist_ok=True)

MONITORED_SERVICES = list(DEFAULT_MONITORED_SERVICES)
COUNTRY_FLAGS_MAP = {}
UFW_PROFILES = {
    k: {
        "incoming": v["incoming"],
        "outgoing": v["outgoing"],
        "rules": list(v["rules"]),
        "remove_rules": list(v["remove_rules"]),
    }
    for k, v in DEFAULT_UFW_PROFILES.items()
}
KNOWN_NETWORKS = {}
sysmon = LinuxSystemMonitor()

DEFAULT_NET_QUOTA = {
    "daily_limit_gb": 3.0,
    "monthly_limit_gb": 0.0,
    "alarm_percent": 80.0,
    "tracked_interfaces": [],
}

DEFAULT_NET_USAGE = {
    "day_key": "",
    "day_rx": 0,
    "day_tx": 0,
    "month_key": "",
    "month_rx": 0,
    "month_tx": 0,
    "alarm_day_warned_80": False,
    "alarm_day_warned_100": False,
    "alarm_month_warned_80": False,
    "alarm_month_warned_100": False,
}

NET_QUOTA = dict(DEFAULT_NET_QUOTA)
NET_USAGE = dict(DEFAULT_NET_USAGE)

_net_session_baseline = None
_net_prev_sample = None
_net_session_rx = 0
_net_session_tx = 0

net_session_item = None
net_day_item = None
net_month_item = None
net_quota_summary_item = None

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
    "ufw_profile": "Dom",
    "last_net_id": None,
    "notified_net_id": None,
    "quota_alarm": False,
    "quota_exceeded": False,
    "quota_max_pct": 0.0,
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
firewall_profile_item = None
ufw_ind_status_item = None
ufw_ind_profile_item = None

# Wiersze raportu UFW osadzone bezpośrednio w menu (jak w Monitor CPU / RAM)
MAX_FW_REPORT_ROWS = 14
ufw_report_summary_items = []
ufw_report_rows = []


def _read_boot_id():
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def load_config():
    global MONITORED_SERVICES, CHECK_INTERVAL_SECONDS, COUNTRY_FLAGS_MAP, UFW_PROFILES, KNOWN_NETWORKS, NET_QUOTA, NET_USAGE
    if CONFIG_FILE.exists():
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
            prof = data.get("ufw_profile")
            if isinstance(prof, str) and prof in DEFAULT_UFW_PROFILES:
                state["ufw_profile"] = prof
            saved_profiles = data.get("ufw_profiles")
            if isinstance(saved_profiles, dict):
                for pname, pdef in DEFAULT_UFW_PROFILES.items():
                    raw_p = saved_profiles.get(pname)
                    if isinstance(raw_p, dict):
                        inc = raw_p.get("incoming") if raw_p.get("incoming") in ("allow", "deny", "reject") else pdef["incoming"]
                        out = raw_p.get("outgoing") if raw_p.get("outgoing") in ("allow", "deny", "reject") else pdef["outgoing"]
                        rules = raw_p.get("rules") if isinstance(raw_p.get("rules"), list) else []
                        rem_rules = raw_p.get("remove_rules") if isinstance(raw_p.get("remove_rules"), list) else []
                        clean_rules = [str(r).strip() for r in rules if isinstance(r, str) and str(r).strip()]
                        clean_rem = [str(r).strip() for r in rem_rules if isinstance(r, str) and str(r).strip()]
                        UFW_PROFILES[pname] = {
                            "incoming": inc,
                            "outgoing": out,
                            "rules": clean_rules,
                            "remove_rules": clean_rem,
                        }
            known = data.get("known_networks")
            if isinstance(known, dict):
                KNOWN_NETWORKS = {
                    str(k): str(v)
                    for k, v in known.items()
                    if isinstance(k, str) and isinstance(v, str) and v in DEFAULT_UFW_PROFILES
                }
            q_cfg = data.get("net_quota")
            if isinstance(q_cfg, dict):
                d_gb = q_cfg.get("daily_limit_gb")
                m_gb = q_cfg.get("monthly_limit_gb")
                a_pct = q_cfg.get("alarm_percent")
                t_if = q_cfg.get("tracked_interfaces")
                if isinstance(d_gb, (int, float)) and d_gb >= 0:
                    NET_QUOTA["daily_limit_gb"] = float(d_gb)
                if isinstance(m_gb, (int, float)) and m_gb >= 0:
                    NET_QUOTA["monthly_limit_gb"] = float(m_gb)
                if isinstance(a_pct, (int, float)) and 1 <= a_pct <= 100:
                    NET_QUOTA["alarm_percent"] = float(a_pct)
                if isinstance(t_if, list) and all(isinstance(x, str) for x in t_if):
                    NET_QUOTA["tracked_interfaces"] = [x.strip() for x in t_if if x.strip()]
            u_cfg = data.get("net_usage")
            if isinstance(u_cfg, dict):
                for k in DEFAULT_NET_USAGE:
                    if k in u_cfg:
                        NET_USAGE[k] = u_cfg[k]
        except Exception:
            pass
    load_net_usage_state()
    _sync_net_usage_periods()


def _atomic_write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    os.replace(tmp_path, path)


_saved_boot_id = ""
_saved_iface_counters = {}
_counted_boot_ids = []
_daily_history = {}


def load_net_usage_state():
    global _saved_boot_id, _saved_iface_counters, _counted_boot_ids, _daily_history
    if not NET_STATE_FILE.exists():
        return
    try:
        raw = json.loads(NET_STATE_FILE.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return
        if isinstance(raw.get("boot_id"), str):
            _saved_boot_id = raw["boot_id"]
        if isinstance(raw.get("counted_boot_ids"), list):
            _counted_boot_ids = [str(x) for x in raw["counted_boot_ids"] if isinstance(x, str)][-20:]
        if isinstance(raw.get("daily_history"), dict):
            _daily_history = dict(raw["daily_history"])
        if isinstance(raw.get("last_iface_counters"), dict):
            parsed_if = {}
            for k, v in raw["last_iface_counters"].items():
                if isinstance(v, (list, tuple)) and len(v) == 2:
                    parsed_if[str(k)] = (int(v[0]), int(v[1]))
            _saved_iface_counters = parsed_if

        saved_day = raw.get("day_key")
        if isinstance(saved_day, str) and saved_day:
            if NET_USAGE.get("day_key") != saved_day:
                for k in ("day_key", "day_rx", "day_tx", "alarm_day_warned_80", "alarm_day_warned_100"):
                    if k in raw:
                        NET_USAGE[k] = raw[k]
            else:
                NET_USAGE["day_rx"] = max(int(NET_USAGE.get("day_rx", 0)), int(raw.get("day_rx", 0)))
                NET_USAGE["day_tx"] = max(int(NET_USAGE.get("day_tx", 0)), int(raw.get("day_tx", 0)))
                NET_USAGE["alarm_day_warned_80"] = bool(NET_USAGE.get("alarm_day_warned_80") or raw.get("alarm_day_warned_80"))
                NET_USAGE["alarm_day_warned_100"] = bool(NET_USAGE.get("alarm_day_warned_100") or raw.get("alarm_day_warned_100"))

        saved_month = raw.get("month_key")
        if isinstance(saved_month, str) and saved_month:
            if NET_USAGE.get("month_key") != saved_month:
                for k in ("month_key", "month_rx", "month_tx", "alarm_month_warned_80", "alarm_month_warned_100"):
                    if k in raw:
                        NET_USAGE[k] = raw[k]
            else:
                NET_USAGE["month_rx"] = max(int(NET_USAGE.get("month_rx", 0)), int(raw.get("month_rx", 0)))
                NET_USAGE["month_tx"] = max(int(NET_USAGE.get("month_tx", 0)), int(raw.get("month_tx", 0)))
                NET_USAGE["alarm_month_warned_80"] = bool(NET_USAGE.get("alarm_month_warned_80") or raw.get("alarm_month_warned_80"))
                NET_USAGE["alarm_month_warned_100"] = bool(NET_USAGE.get("alarm_month_warned_100") or raw.get("alarm_month_warned_100"))
    except Exception:
        pass


def save_net_usage_state():
    try:
        cur_day = NET_USAGE.get("day_key") or _current_day_key()
        d_rx = int(NET_USAGE.get("day_rx", 0))
        d_tx = int(NET_USAGE.get("day_tx", 0))
        _daily_history[cur_day] = {
            "rx_bytes": d_rx,
            "tx_bytes": d_tx,
            "total_mb": round((d_rx + d_tx) / (1024 ** 2), 2),
        }
        if len(_daily_history) > 62:
            for old_k in sorted(_daily_history.keys())[:-62]:
                _daily_history.pop(old_k, None)

        payload = dict(NET_USAGE)
        payload["boot_id"] = _read_boot_id()
        payload["counted_boot_ids"] = _counted_boot_ids[-20:]
        if _net_prev_sample:
            payload["last_iface_counters"] = {
                k: [int(v[0]), int(v[1])] for k, v in _net_prev_sample.items()
            }
        elif _saved_iface_counters:
            payload["last_iface_counters"] = {
                k: [int(v[0]), int(v[1])] for k, v in _saved_iface_counters.items()
            }
        payload["daily_history"] = _daily_history
        payload["updated_at"] = datetime.datetime.now().isoformat(timespec="seconds")
        _atomic_write_json(NET_STATE_FILE, payload)
    except Exception:
        pass


def append_net_usage_log(event="sample"):
    try:
        NET_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        day_rx_mb = int(NET_USAGE.get("day_rx", 0)) / (1024 ** 2)
        day_tx_mb = int(NET_USAGE.get("day_tx", 0)) / (1024 ** 2)
        day_tot_mb = day_rx_mb + day_tx_mb
        mon_rx_mb = int(NET_USAGE.get("month_rx", 0)) / (1024 ** 2)
        mon_tx_mb = int(NET_USAGE.get("month_tx", 0)) / (1024 ** 2)
        mon_tot_mb = mon_rx_mb + mon_tx_mb
        sess_tot_mb = (_net_session_rx + _net_session_tx) / (1024 ** 2)
        line = (
            f"{now_str} | {event:<11} | "
            f"Dzien ({NET_USAGE.get('day_key', '-')}): {day_tot_mb:8.2f} MB (↓{day_rx_mb:.2f} ↑{day_tx_mb:.2f}) | "
            f"Miesiac ({NET_USAGE.get('month_key', '-')}): {mon_tot_mb:9.2f} MB (↓{mon_rx_mb:.2f} ↑{mon_tx_mb:.2f}) | "
            f"Sesja: {sess_tot_mb:7.2f} MB\n"
        )
        with open(NET_LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line)
    except Exception:
        pass


def save_config():
    payload = {
        "monitored_services": MONITORED_SERVICES,
        "check_interval_seconds": CHECK_INTERVAL_SECONDS,
        "country_flags": COUNTRY_FLAGS_MAP,
        "ufw_profile": state.get("ufw_profile", "Dom"),
        "ufw_profiles": UFW_PROFILES,
        "known_networks": KNOWN_NETWORKS,
        "net_quota": NET_QUOTA,
        "net_usage": NET_USAGE,
    }
    _atomic_write_json(CONFIG_FILE, payload)
    save_net_usage_state()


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
        ("Application Logs (użytkownika)", [home / ".local" / "state"]),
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
        lines.append(f"• {label}: {format_bytes(cat_size)}")

    lines.append(f"\nŁącznie do odzyskania (podgląd): {format_bytes(grand_total)}")
    lines.append("Tryb podglądu — nic nie zostało usunięte.")
    return "\n".join(lines)


def scan_cleanup_dialog(_item=None):
    summary = scan_cleanup_preview()
    show_message("Czyszczenie dysku — podgląd (Skanuj)", summary, Gtk.MessageType.INFO)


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


def get_profile_dot(profile_name):
    if profile_name == "Dom":
        return "🟢"
    if profile_name == "Biuro":
        return "🔵"
    return "🔴"


def update_top_bar_label():
    if not indicator:
        return
    suffix = ""
    if state["flag_missing"] and state["code"]:
        suffix += f"  [{state['code']}]"
    quota_dot = ""
    if float(NET_QUOTA.get("daily_limit_gb", 0.0)) > 0 or float(NET_QUOTA.get("monthly_limit_gb", 0.0)) > 0:
        if state.get("quota_exceeded"):
            quota_dot = " 🔴"
        elif state.get("quota_alarm"):
            quota_dot = " 🟠"
        else:
            quota_dot = " 🟢"
    indicator.set_label(
        f"CPU {state['cpu_total']:.0f}%  RAM {state['ram_percent']:.0f}%{suffix}{quota_dot}",
        "CPU 100%  RAM 100%  [XX] 🔴",
    )


def refresh_firewall_status(_item=None):
    state["ufw_enabled"] = get_ufw_status()
    prof_name = state.get("ufw_profile") or "Dom"
    pdot = get_profile_dot(prof_name)

    if firewall_status_item:
        dot = "🟢" if state["ufw_enabled"] else "🔴"
        txt = "UFW: ON" if state["ufw_enabled"] else "UFW: OFF"
        firewall_status_item.set_label(f"{dot}  {txt}")

    if firewall_profile_item:
        firewall_profile_item.set_label(f"{pdot}  Profil: {prof_name}")

    if ufw_ind_status_item:
        dot = "🟢" if state["ufw_enabled"] else "🔴"
        txt = "UFW: ON" if state["ufw_enabled"] else "UFW: OFF"
        ufw_ind_status_item.set_label(f"{dot}  {txt}")

    if ufw_ind_profile_item:
        ufw_ind_profile_item.set_label(f"{pdot}  Profil: {prof_name}")

    if ufw_indicator:
        icon_name, icon_found = resolve_ufw_icon_name(state["ufw_enabled"])
        ufw_indicator.set_icon_full(
            icon_name,
            "UFW włączony" if state["ufw_enabled"] else "UFW wyłączony",
        )
        if icon_found:
            ufw_indicator.set_label(f"{pdot} {prof_name}", "🔴 Publiczny")
        else:
            fallback_txt = "UFW: ON" if state["ufw_enabled"] else "UFW: OFF"
            ufw_indicator.set_label(f"{fallback_txt} | {prof_name}", "UFW: OFF | Publiczny")


def restart_ufw(_item=None):
    pkexec = shutil.which("pkexec")
    ufw = shutil.which("ufw")

    if not pkexec or not ufw:
        show_message("Błąd", "Nie znaleziono pkexec lub ufw.", Gtk.MessageType.WARNING)
        return

    question = Gtk.MessageDialog(
        transient_for=None,
        modal=True,
        message_type=Gtk.MessageType.QUESTION,
        buttons=Gtk.ButtonsType.YES_NO,
        text="Zrestartować firewall (UFW)?",
    )
    question.format_secondary_text("Przeładuje reguły zapory sieciowej UFW.")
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
            output or "Nie udało się zrestartować UFW albo operację anulowano.",
            Gtk.MessageType.WARNING,
        )


def parse_ufw_numbered_rules(raw_text):
    rules = []
    pattern = re.compile(r"^\[\s*(\d+)\]\s+(.*)$")
    for line in (raw_text or "").splitlines():
        m = pattern.match(line.strip())
        if m:
            rules.append((m.group(1), m.group(2).strip()))
    return rules


def build_ufw_rule_args(direction, action, port_txt, proto, iface_txt, from_txt):
    args = ["ufw", action]
    if direction in ("in", "out"):
        args.append(direction)
    if iface_txt:
        args.extend(["on", iface_txt])
    if proto in ("tcp", "udp"):
        args.extend(["proto", proto])
    if from_txt:
        args.extend(["from", from_txt, "to", "any"])
    elif port_txt:
        args.extend(["to", "any"])
    if port_txt:
        args.extend(["port", port_txt])
    return args


def _normalize_rule_tokens(rule_spec):
    toks = [t for t in (rule_spec or "").strip().split() if t.lower() != "delete"]
    return toks


def _rule_matches_description(rule_spec, rule_desc):
    desc_low = (rule_desc or "").lower()
    toks = [t.lower() for t in _normalize_rule_tokens(rule_spec)]
    if not toks:
        return False
    meaningful = [t for t in toks if t not in ("to", "any", "proto")]
    if not meaningful:
        return False
    return all(m in desc_low for m in meaningful)


def apply_ufw_profile(profile_name, _item=None, ask_confirm=True):
    if profile_name not in UFW_PROFILES:
        return

    pkexec = shutil.which("pkexec")
    ufw = shutil.which("ufw")
    if not pkexec or not ufw:
        show_message("Firewall", "Nie znaleziono pkexec lub ufw.", Gtk.MessageType.WARNING)
        return

    pdef = UFW_PROFILES[profile_name]
    inc = pdef.get("incoming", "deny")
    out = pdef.get("outgoing", "allow")
    add_rules = pdef.get("rules", [])
    rem_rules = pdef.get("remove_rules", [])

    if ask_confirm:
        add_txt = "\n".join(f"  + {r}" for r in add_rules) if add_rules else "  (brak nowych reguł)"
        rem_txt = "\n".join(f"  - {r}" for r in rem_rules) if rem_rules else "  (brak reguł do usunięcia)"
        q = Gtk.MessageDialog(
            transient_for=None,
            modal=True,
            message_type=Gtk.MessageType.QUESTION,
            buttons=Gtk.ButtonsType.YES_NO,
            text=f"Zastosować profil zapory: {profile_name}?",
        )
        q.format_secondary_text(
            f"Polityki: przychodzące={inc}, wychodzące={out}\n"
            f"Dodawane reguły:\n{add_txt}\n"
            f"Usuwane reguły przy zmianie:\n{rem_txt}\n\n"
            "Zmiany stosowane są na żywo przez ufw bez restartowania usługi."
        )
        ans = q.run()
        q.destroy()
        if ans != Gtk.ResponseType.YES:
            return

    shell_parts = [
        f"{ufw} default {inc} incoming",
        f"{ufw} default {out} outgoing",
    ]

    if rem_rules:
        st_code, st_out = run_command([pkexec, ufw, "status", "numbered"], timeout=20)
        if st_code == 0:
            numbered = parse_ufw_numbered_rules(st_out)
            nums_to_delete = set()
            for r_spec in rem_rules:
                for num_str, desc in numbered:
                    if _rule_matches_description(r_spec, desc):
                        nums_to_delete.add(int(num_str))
            for n in sorted(nums_to_delete, reverse=True):
                shell_parts.append(f"{ufw} --force delete {n}")

    for r in add_rules:
        clean_r = r.strip()
        if clean_r:
            shell_parts.append(f"{ufw} {clean_r}")

    code, output = run_command([pkexec, "sh", "-c", " && ".join(shell_parts)], timeout=30)
    if code == 0:
        state["ufw_profile"] = profile_name
        save_config()
        refresh_firewall_status()
        show_message("Firewall — profil", f"Zastosowano profil: {profile_name} (bez restartu usługi).")
    else:
        show_message(
            "Firewall — profil",
            output or "Nie udało się zastosować profilu albo operację anulowano.",
            Gtk.MessageType.WARNING,
        )


def _port_service_label(port_str, proto):
    if not port_str or not port_str.isdigit():
        return ""
    p = int(port_str)
    if p in KNOWN_PORTS:
        return f" ({KNOWN_PORTS[p]})"
    try:
        return f" ({socket.getservbyport(p, proto.lower())})"
    except OSError:
        return ""


def collect_firewall_report_data():
    raw_parts = []
    for log_path in ("/var/log/ufw.log", "/var/log/syslog"):
        try:
            p = Path(log_path)
            if p.exists() and os.access(p, os.R_OK):
                for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if "UFW BLOCK" in line:
                        raw_parts.append(line.strip())
        except OSError:
            continue

    if shutil.which("journalctl"):
        j_code, j_out = run_command(["journalctl", "-k", "--no-pager", "-n", "400"], timeout=5)
        if j_code == 0 and j_out:
            for line in j_out.splitlines():
                if "UFW BLOCK" in line:
                    raw_parts.append(line.strip())

    unique_logs = sorted(set(raw_parts))

    blocked_counts = Counter()
    blocked_ips = set()
    blocked_ports = set()

    for line in unique_logs:
        kv = dict(re.findall(r"\b([A-Z]+)=([^\s]+)", line))
        proto = kv.get("PROTO", "-")
        dpt = kv.get("DPT", "-")
        spt = kv.get("SPT", "-")
        src = kv.get("SRC", "-")
        if src != "-":
            blocked_ips.add(src)
        if dpt != "-":
            blocked_ports.add(dpt)
        blocked_counts[(proto, dpt, spt, src)] += 1

    _, ss_out = run_command(["ss", "-tunap"], timeout=6)
    rows = []
    seen_rows = set()

    for sl in (ss_out or "").splitlines():
        parts = sl.split()
        if len(parts) < 5:
            continue
        proto = parts[0].upper()
        if proto not in ("TCP", "UDP"):
            continue

        local_addr = parts[3]
        peer_addr = parts[4]
        m_loc = re.match(r"^(?:\[([^\]]+)\]|([^:%]+)(?:%[^:]+)?):([0-9]+)$", local_addr)
        m_rem = re.match(r"^(?:\[([^\]]+)\]|([^:%]+)(?:%[^:]+)?):([0-9]+|\*)$", peer_addr)

        lport = m_loc.group(3) if m_loc else "-"
        rip = (m_rem.group(1) or m_rem.group(2)) if m_rem else peer_addr
        rport = m_rem.group(3) if m_rem else "-"

        procs = sorted(set(re.findall(r'"([^"]+)"', sl)))
        prog_str = ", ".join(procs) if procs else "-"

        is_blocked = (rip in blocked_ips) or (lport in blocked_ports) or (rport in blocked_ports)
        cnt = blocked_counts.get((proto, lport, rport, rip), 0)
        if is_blocked and cnt == 0:
            for (_, b_dpt, _, b_src), b_cnt in blocked_counts.items():
                if b_src == rip or b_dpt == lport:
                    cnt += b_cnt

        port_col = (lport + _port_service_label(lport, proto)) if lport != "-" else "-"
        if rport.isdigit() and int(rport) in KNOWN_PORTS and lport != rport and lport != "-":
            port_col = f"{lport} ->{KNOWN_PORTS[int(rport)]}"

        status_str = f"BLOCK ({cnt}x)" if is_blocked else "OK"
        row_key = (prog_str, status_str, proto, port_col, rip)
        if row_key not in seen_rows:
            seen_rows.add(row_key)
            rows.append({
                "blocked": is_blocked,
                "program": prog_str,
                "status": status_str,
                "proto": proto,
                "port": port_col,
                "addr": rip,
            })

    for (b_pr, b_dpt, b_spt, b_src), b_cnt in blocked_counts.most_common():
        already = any(r["blocked"] and (r["addr"] == b_src or r["port"].startswith(b_dpt + " ")) for r in rows)
        if not already:
            port_col = b_dpt + _port_service_label(b_dpt, b_pr)
            if b_dpt.isdigit() and int(b_dpt) >= 32768 and b_spt.isdigit() and int(b_spt) in KNOWN_PORTS:
                port_col = f"{b_dpt} <-{KNOWN_PORTS[int(b_spt)]}"
            rows.append({
                "blocked": True,
                "program": "-",
                "status": f"BLOCK ({b_cnt}x)",
                "proto": b_pr,
                "port": port_col,
                "addr": b_src,
            })

    rows.sort(key=lambda r: (0 if r["blocked"] else 1, r["program"] == "-", r["program"], r["addr"], r["port"]))
    block_rows_count = sum(1 for r in rows if r["blocked"])
    ok_rows_count = sum(1 for r in rows if not r["blocked"])
    return rows, len(unique_logs), block_rows_count, ok_rows_count


def refresh_firewall_report_menu():
    """Aktualizuje osadzone w menu wiersze raportu ruchu (jak w Monitor CPU / RAM), bez otwierania osobnego okna."""
    if not ufw_report_rows and not ufw_report_summary_items:
        return

    rows, total_block_events, block_cnt, ok_cnt = collect_firewall_report_data()
    summary_dot = "🔴" if total_block_events > 0 else "🟢"
    summary_text = (
        f"{summary_dot}  Raport: BLOCK {total_block_events} ({block_cnt})  |  OK {ok_cnt}"
    )
    for s_item in ufw_report_summary_items:
        s_item.set_label(summary_text)

    for row_group in ufw_report_rows:
        for idx, item in enumerate(row_group):
            if idx < len(rows):
                r = rows[idx]
                dot = "🔴" if r["blocked"] else "🟢"
                port_part = f" :{r['port']}" if r["port"] != "-" else ""
                item.set_label(
                    f"{dot}  {r['program']}  |  {r['status']}  |  {r['proto']}{port_part}  |  {r['addr']}"
                )
                item.show()
            else:
                if idx == 0:
                    item.set_label("⚪  Brak aktywnych połączeń i blokad")
                    item.show()
                else:
                    item.hide()


def open_firewall_manager_dialog(_item=None):
    pkexec = shutil.which("pkexec")
    ufw = shutil.which("ufw")
    if not pkexec or not ufw:
        show_message("Firewall", "Nie znaleziono pkexec lub ufw.", Gtk.MessageType.WARNING)
        return

    dialog = Gtk.Dialog(
        title="Zarządzanie zaporą UFW — profile i reguły",
        transient_for=None,
        modal=True,
    )
    dialog.add_button("Zamknij", Gtk.ResponseType.CLOSE)
    dialog.set_default_size(740, 480)

    content = dialog.get_content_area()
    content.set_spacing(8)
    content.set_margin_top(10)
    content.set_margin_bottom(10)
    content.set_margin_start(10)
    content.set_margin_end(10)

    top_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    lbl_profile = Gtk.Label(label="Profil:", xalign=0)
    combo_profile = Gtk.ComboBoxText()
    for pname in ("Dom", "Biuro", "Publiczny"):
        combo_profile.append_text(pname)

    current_prof = state.get("ufw_profile") or "Dom"
    idx_active = ("Dom", "Biuro", "Publiczny").index(current_prof) if current_prof in ("Dom", "Biuro", "Publiczny") else 0
    combo_profile.set_active(idx_active)

    btn_apply_prof = Gtk.Button(label="Zastosuj profil")
    btn_refresh = Gtk.Button(label="Odśwież reguły")

    top_bar.pack_start(lbl_profile, False, False, 0)
    top_bar.pack_start(combo_profile, False, False, 0)
    top_bar.pack_start(btn_apply_prof, False, False, 0)
    top_bar.pack_end(btn_refresh, False, False, 0)

    pol_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    cmb_inc = Gtk.ComboBoxText()
    for p in ("deny", "allow", "reject"):
        cmb_inc.append_text(p)
    cmb_out = Gtk.ComboBoxText()
    for p in ("allow", "deny", "reject"):
        cmb_out.append_text(p)
    btn_save_pol = Gtk.Button(label="Zapisz polityki profilu")

    pol_bar.pack_start(Gtk.Label(label="Przychodzące:", xalign=0), False, False, 0)
    pol_bar.pack_start(cmb_inc, False, False, 0)
    pol_bar.pack_start(Gtk.Label(label="Wychodzące:", xalign=0), False, False, 0)
    pol_bar.pack_start(cmb_out, False, False, 0)
    pol_bar.pack_end(btn_save_pol, False, False, 0)

    store = Gtk.ListStore(str, str)
    tree = Gtk.TreeView(model=store)
    tree.append_column(Gtk.TreeViewColumn("Nr", Gtk.CellRendererText(), text=0))
    col_rule = Gtk.TreeViewColumn("Aktywna reguła UFW", Gtk.CellRendererText(), text=1)
    col_rule.set_expand(True)
    tree.append_column(col_rule)

    scroller = Gtk.ScrolledWindow()
    scroller.set_vexpand(True)
    scroller.add(tree)

    prof_rules_lbl = Gtk.Label(label="", xalign=0)
    prof_rules_lbl.set_line_wrap(True)

    action_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
    btn_add = Gtk.Button(label="+ Dodaj regułę")
    btn_del = Gtk.Button(label="- Usuń zaznaczoną")
    btn_clear_prof_rules = Gtk.Button(label="Wyczyść reguły profilu")
    chk_save_to_profile = Gtk.CheckButton(label="Zapisz w wybranym profilu")
    chk_save_to_profile.set_active(True)

    action_bar.pack_start(btn_add, False, False, 0)
    action_bar.pack_start(btn_del, False, False, 0)
    action_bar.pack_start(btn_clear_prof_rules, False, False, 0)
    action_bar.pack_end(chk_save_to_profile, False, False, 0)

    def sync_profile_ui(_combo=None):
        pname = combo_profile.get_active_text() or "Dom"
        pdef = UFW_PROFILES.setdefault(pname, {"incoming": "deny", "outgoing": "allow", "rules": [], "remove_rules": []})
        inc_list = ("deny", "allow", "reject")
        out_list = ("allow", "deny", "reject")
        cmb_inc.set_active(inc_list.index(pdef.get("incoming", "deny")) if pdef.get("incoming", "deny") in inc_list else 0)
        cmb_out.set_active(out_list.index(pdef.get("outgoing", "allow")) if pdef.get("outgoing", "allow") in out_list else 0)
        r_add = ", ".join(pdef.get("rules", [])) or "brak"
        r_rem = ", ".join(pdef.get("remove_rules", [])) or "brak"
        prof_rules_lbl.set_text(f"Profil '{pname}' — dodawane: [{r_add}] | usuwane przy zmianie: [{r_rem}]")

    def on_save_policies(_btn):
        pname = combo_profile.get_active_text() or "Dom"
        pdef = UFW_PROFILES.setdefault(pname, {"incoming": "deny", "outgoing": "allow", "rules": [], "remove_rules": []})
        pdef["incoming"] = cmb_inc.get_active_text() or "deny"
        pdef["outgoing"] = cmb_out.get_active_text() or "allow"
        save_config()
        sync_profile_ui()
        show_message("Profil UFW", f"Zapisano polityki dla profilu '{pname}'.")

    def on_clear_prof_rules(_btn):
        pname = combo_profile.get_active_text() or "Dom"
        pdef = UFW_PROFILES.setdefault(pname, {"incoming": "deny", "outgoing": "allow", "rules": [], "remove_rules": []})
        pdef["rules"] = []
        pdef["remove_rules"] = []
        save_config()
        sync_profile_ui()

    def load_rules():
        store.clear()
        code, out = run_command([pkexec, ufw, "status", "numbered"], timeout=20)
        if code != 0:
            show_message("UFW", out or "Nie udało się pobrać listy reguł.", Gtk.MessageType.WARNING)
            return
        for num, desc in parse_ufw_numbered_rules(out):
            store.append([num, desc])

    def on_apply_profile(_btn):
        pname = combo_profile.get_active_text() or "Dom"
        apply_ufw_profile(pname, ask_confirm=True)
        load_rules()

    def on_add_rule(_btn):
        pname = combo_profile.get_active_text() or "Dom"
        add_dlg = Gtk.Dialog(title=f"Nowa reguła UFW ({pname})", transient_for=dialog, modal=True)
        add_dlg.add_button("Anuluj", Gtk.ResponseType.CANCEL)
        add_dlg.add_button("Dodaj", Gtk.ResponseType.OK)

        grid = Gtk.Grid(column_spacing=8, row_spacing=8)
        grid.set_margin_top(10)
        grid.set_margin_bottom(10)
        grid.set_margin_start(10)
        grid.set_margin_end(10)

        cmb_dir = Gtk.ComboBoxText()
        for d in ("in", "out", "both"):
            cmb_dir.append_text(d)
        cmb_dir.set_active(0)

        cmb_act = Gtk.ComboBoxText()
        for a in ("allow", "deny", "reject", "limit"):
            cmb_act.append_text(a)
        cmb_act.set_active(0)

        ent_port = Gtk.Entry(placeholder_text="np. 8080 lub ssh")
        cmb_proto = Gtk.ComboBoxText()
        for pr in ("brak", "tcp", "udp"):
            cmb_proto.append_text(pr)
        cmb_proto.set_active(1)

        ent_iface = Gtk.Entry(placeholder_text="np. wlo1 lub waydroid0")
        ent_from = Gtk.Entry(placeholder_text="np. 192.168.43.0/24")

        rows = [
            ("Kierunek:", cmb_dir),
            ("Akcja:", cmb_act),
            ("Port / usługa:", ent_port),
            ("Protokół:", cmb_proto),
            ("Interfejs:", ent_iface),
            ("Źródło (IP/sieć):", ent_from),
        ]
        for idx, (lbl_txt, widget) in enumerate(rows):
            grid.attach(Gtk.Label(label=lbl_txt, xalign=0), 0, idx, 1, 1)
            grid.attach(widget, 1, idx, 1, 1)

        add_dlg.get_content_area().pack_start(grid, True, True, 0)
        add_dlg.show_all()
        resp = add_dlg.run()

        direction = cmb_dir.get_active_text() or "in"
        action = cmb_act.get_active_text() or "allow"
        port_txt = ent_port.get_text().strip()
        proto = cmb_proto.get_active_text() or "brak"
        iface_txt = ent_iface.get_text().strip()
        from_txt = ent_from.get_text().strip()
        add_dlg.destroy()

        if resp != Gtk.ResponseType.OK:
            return

        rule_args = build_ufw_rule_args(direction, action, port_txt, proto, iface_txt, from_txt)
        code, out = run_command([pkexec, *rule_args], timeout=20)
        if code == 0:
            if chk_save_to_profile.get_active():
                rule_spec = " ".join(rule_args[1:])
                p_rules = UFW_PROFILES.setdefault(
                    pname,
                    {"incoming": "deny", "outgoing": "allow", "rules": [], "remove_rules": []},
                )["rules"]
                if rule_spec not in p_rules:
                    p_rules.append(rule_spec)
                save_config()
                sync_profile_ui()
            load_rules()
        else:
            show_message("UFW", out or "Nie udało się dodać reguły.", Gtk.MessageType.WARNING)

    def on_delete_rule(_btn):
        pname = combo_profile.get_active_text() or "Dom"
        model, tree_iter = tree.get_selection().get_selected()
        if not tree_iter:
            show_message("UFW", "Najpierw zaznacz regułę na liście.", Gtk.MessageType.INFO)
            return
        rule_num, rule_desc = model[tree_iter]
        q = Gtk.MessageDialog(
            transient_for=dialog,
            modal=True,
            message_type=Gtk.MessageType.QUESTION,
            buttons=Gtk.ButtonsType.YES_NO,
            text=f"Usunąć regułę [{rule_num}]?",
        )
        q.format_secondary_text(rule_desc)
        ans = q.run()
        q.destroy()
        if ans != Gtk.ResponseType.YES:
            return

        code, out = run_command([pkexec, ufw, "--force", "delete", rule_num], timeout=20)
        if code == 0:
            if chk_save_to_profile.get_active():
                pdef = UFW_PROFILES.setdefault(
                    pname,
                    {"incoming": "deny", "outgoing": "allow", "rules": [], "remove_rules": []},
                )
                matched_add = [r for r in pdef.get("rules", []) if _rule_matches_description(r, rule_desc)]
                if matched_add:
                    pdef["rules"] = [r for r in pdef.get("rules", []) if r not in matched_add]
                else:
                    rem_list = pdef.setdefault("remove_rules", [])
                    if rule_desc not in rem_list:
                        rem_list.append(rule_desc)
                save_config()
                sync_profile_ui()
            load_rules()
        else:
            show_message("UFW", out or "Nie udało się usunąć reguły.", Gtk.MessageType.WARNING)

    combo_profile.connect("changed", sync_profile_ui)
    btn_save_pol.connect("clicked", on_save_policies)
    btn_clear_prof_rules.connect("clicked", on_clear_prof_rules)
    btn_apply_prof.connect("clicked", on_apply_profile)
    btn_refresh.connect("clicked", lambda _b: load_rules())
    btn_add.connect("clicked", on_add_rule)
    btn_del.connect("clicked", on_delete_rule)

    content.pack_start(top_bar, False, False, 0)
    content.pack_start(pol_bar, False, False, 0)
    content.pack_start(scroller, True, True, 0)
    content.pack_start(prof_rules_lbl, False, False, 0)
    content.pack_start(action_bar, False, False, 0)
    dialog.show_all()

    sync_profile_ui()
    load_rules()
    dialog.run()
    dialog.destroy()


def get_current_network_id():
    _, out = run_command(["nmcli", "-t", "-f", "ACTIVE,TYPE,NAME", "connection", "show", "--active"], timeout=5)
    for line in out.splitlines():
        parts = line.split(":")
        if len(parts) < 3:
            continue
        active_flag = parts[0].strip().lower()
        conn_type = parts[1].strip().lower()
        conn_name = parts[2].strip()
        if active_flag not in ("yes", "tak") or not conn_name:
            continue
        if conn_type in ("vpn", "wireguard", "tun", "tap"):
            continue
        if "wireless" in conn_type or "wifi" in conn_type:
            return f"wifi:{conn_name}"
        return f"conn:{conn_name}"
    return None


def check_new_network_popup():
    net_id = get_current_network_id()
    if not net_id:
        state["last_net_id"] = None
        return

    if net_id == state.get("last_net_id"):
        return
    state["last_net_id"] = net_id

    if net_id in KNOWN_NETWORKS:
        return

    if state.get("notified_net_id") == net_id:
        return
    state["notified_net_id"] = net_id

    display_net = net_id.split(":", 1)[1] if ":" in net_id else net_id

    q = Gtk.Dialog(
        title="Wykryto nową sieć",
        transient_for=None,
        modal=True,
    )
    q.add_button("Zostaw obecny", Gtk.ResponseType.CANCEL)
    q.add_button("Profil: Publiczny", Gtk.ResponseType.APPLY)
    q.add_button("Profil: Dom", Gtk.ResponseType.OK)
    q.set_default_size(420, 160)

    box = q.get_content_area()
    box.set_spacing(8)
    box.set_margin_top(12)
    box.set_margin_bottom(12)
    box.set_margin_start(12)
    box.set_margin_end(12)

    lbl = Gtk.Label(
        label=f"Połączono z nową siecią: {display_net}\n"
              f"Obecny profil zapory: {state.get('ufw_profile')}.\n"
              "Wybierz profil przed połączeniem z VPN:",
        xalign=0,
    )
    chk_remember = Gtk.CheckButton(label="Zapamiętaj tę sieć dla wybranego profilu")
    chk_remember.set_active(True)

    box.pack_start(lbl, False, False, 0)
    box.pack_start(chk_remember, False, False, 0)
    q.show_all()

    resp = q.run()
    remember = chk_remember.get_active()
    q.destroy()

    chosen_profile = None
    if resp == Gtk.ResponseType.APPLY:
        chosen_profile = "Publiczny"
    elif resp == Gtk.ResponseType.OK:
        chosen_profile = "Dom"

    if chosen_profile:
        if remember:
            KNOWN_NETWORKS[net_id] = chosen_profile
            save_config()
        apply_ufw_profile(chosen_profile, ask_confirm=False)
    elif remember:
        KNOWN_NETWORKS[net_id] = state.get("ufw_profile") or "Dom"
        save_config()


def fetch_bytes(url, timeout=8, limit=300_000):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "vpn-country-indicator/1.0"},
    )

    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(limit + 1)

    if len(data) > limit:
        raise ValueError("Odpowiedź jest za duża.")

    return data


def make_placeholder():
    path = CACHE_DIR / "unknown.svg"

    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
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
        return "🟢"
    if value < 50.0:
        return "🔵"
    if value < 75.0:
        return "🟡"
    if value < 100.0:
        return "🟠"
    return "🔴"


def get_process_cpu_dot(cpu_pct):
    if cpu_pct < 25.0:
        return "🟢"
    if cpu_pct < 50.0:
        return "🔵"
    if cpu_pct < 100.0:
        return "🟡"
    if cpu_pct < 200.0:
        return "🟠"
    return "🔴"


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
            raise ValueError("Serwer nie zwrócił pliku SVG.")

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
        return "PL — Polska"
    if code == "US":
        return "US — USA"

    return f"{code} — {api_name or 'kraj nierozpoznany'}"


def update_status():
    if not status_item:
        return

    if state["country"]:
        flag_note = " (brak flagi)" if state["flag_missing"] else ""
        status_item.set_label(f"{state['country']}{flag_note} | IP: {state['ip']}")
    else:
        status_item.set_label("Kraj/IP: sprawdzanie…")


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
        show_message("Pamięć Swap", "Swap jest już pusty (0 MB użycia).")
        return

    if mem["ram_free"] < mem["swap_used"]:
        show_message(
            "Pamięć Swap",
            f"Uwaga: wolnego RAM-u ({mem['ram_free'] / (1024**2):.0f} MB) "
            f"jest mniej niż zajętego swapu ({mem['swap_used'] / (1024**2):.0f} MB).\n"
            "Zwolnienie swapu może spowolnić system lub zakończyć ciężkie procesy (np. LLM).",
            Gtk.MessageType.WARNING,
        )

    pkexec = shutil.which("pkexec")
    swapoff = shutil.which("swapoff")
    swapon = shutil.which("swapon")
    if not pkexec or not swapoff or not swapon:
        show_message("Błąd", "Nie znaleziono pkexec, swapoff lub swapon.", Gtk.MessageType.WARNING)
        return

    question = Gtk.MessageDialog(
        transient_for=None,
        modal=True,
        message_type=Gtk.MessageType.QUESTION,
        buttons=Gtk.ButtonsType.YES_NO,
        text="Zwolnić pamięć Swap?",
    )
    question.format_secondary_text(
        "Wykonuje swapoff -a oraz swapon -a, przenosząc dane ze swapu z powrotem do RAM."
    )
    answer = question.run()
    question.destroy()

    if answer != Gtk.ResponseType.YES:
        return

    code, out = run_command([pkexec, "sh", "-c", f"{swapoff} -a && {swapon} -a"], timeout=60)
    GLib.idle_add(refresh_resource_monitor)
    if code == 0:
        show_message("Pamięć Swap", "Zwolniono swap i ponownie go aktywowano.")
    else:
        show_message("Pamięć Swap", out or "Nie udało się zwolnić swapu.", Gtk.MessageType.WARNING)


def network_diagnostics(_item):
    lines = ["=== Usługi ==="]

    for service in ("NetworkManager", "systemd-resolved"):
        _, output = run_command(["systemctl", "is-active", service])
        lines.append(f"{service}: {output or 'brak wyniku'}")

    lines.append("\n=== Aktywne połączenia VPN ===")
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
            else "brak odpowiedzi; ping może być blokowany"
        )
    )

    dns_code, _ = run_command(["getent", "ahosts", "example.com"])
    lines.append(
        "DNS example.com: " + ("działa" if dns_code == 0 else "nie działa")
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
            "Nie wykryto karty Wi-Fi zarządzanej przez NetworkManager.",
        )
        return

    run_command(["nmcli", "radio", "wifi", "on"])
    run_command(["nmcli", "device", "disconnect", wifi_device])

    code, output = run_command(
        ["nmcli", "device", "connect", wifi_device],
        timeout=20,
    )

    if code == 0:
        show_message("Wi-Fi", f"Połączono ponownie przez {wifi_device}.\n{output}")
    else:
        show_message(
            "Wi-Fi",
            f"Nie udało się połączyć przez {wifi_device}.\n{output}",
            Gtk.MessageType.WARNING,
        )


def restart_service(service):
    pkexec = shutil.which("pkexec")
    systemctl = shutil.which("systemctl")

    if not pkexec or not systemctl:
        show_message("Błąd", "Nie znaleziono pkexec lub systemctl.")
        return

    question = Gtk.MessageDialog(
        transient_for=None,
        modal=True,
        message_type=Gtk.MessageType.WARNING,
        buttons=Gtk.ButtonsType.YES_NO,
        text=f"Zrestartować usługę {service}?",
    )
    question.format_secondary_text(
        "Restart NetworkManagera może na chwilę rozłączyć internet "
        "i wpłynąć na Waydroida lub Multipassa."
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
        show_message("Usługa", f"Zrestartowano: {service}")
    else:
        show_message(
            "Błąd",
            output or "Operacja została anulowana albo nie powiodła się.",
            Gtk.MessageType.WARNING,
        )


def control_monitored_service(service, action):
    pkexec = shutil.which("pkexec")
    systemctl = shutil.which("systemctl")

    if not pkexec or not systemctl:
        show_message("Błąd", "Nie znaleziono pkexec lub systemctl.")
        return

    code, output = run_command(
        [pkexec, systemctl, action, service],
        timeout=30,
    )

    if code == 0:
        show_message("Usługa", f"Wykonano '{action}' dla: {service}")
    else:
        show_message(
            "Błąd",
            output or f"Nie udało się wykonać '{action}' dla {service}.",
            Gtk.MessageType.WARNING,
        )

    refresh_services_menu()


def refresh_services_menu():
    if not services_menu:
        return

    for child in services_menu.get_children():
        services_menu.remove(child)

    if not MONITORED_SERVICES:
        empty = Gtk.MenuItem(label="Brak skonfigurowanych usług")
        empty.set_sensitive(False)
        services_menu.append(empty)
        services_menu.show_all()
        return

    for service in MONITORED_SERVICES:
        code, status_out = run_command(["systemctl", "is-active", service], timeout=4)
        active_text = status_out.splitlines()[0] if status_out else "unknown"
        is_active = (code == 0 and active_text == "active")
        dot = "🟢" if is_active else "⚪"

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

        item_disable = Gtk.MenuItem(label="Wyłącz autostart (disable)")
        item_disable.connect(
            "activate",
            lambda _w, s=service: control_monitored_service(s, "disable"),
        )
        sub.append(item_disable)

        item_enable = Gtk.MenuItem(label="Włącz autostart (enable)")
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
            f"Nie udało się zmienić stanu {desktop_path.name}:\n{err}",
            Gtk.MessageType.WARNING,
        )


def add_autostart_dialog(_item=None):
    AUTOSTART_DIR.mkdir(parents=True, exist_ok=True)

    dialog = Gtk.Dialog(
        title="Dodaj aplikację do autostartu",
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
    ent_search = Gtk.Entry(placeholder_text="Szukaj w .desktop (np. firefox, calculator…)")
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

    lbl_exec = Gtk.Label(label="Polecenie / ścieżka:", xalign=0)
    exec_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
    ent_exec = Gtk.Entry()
    btn_browse = Gtk.Button(label="Przeglądaj…")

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
        show_message("Autostart", "Podaj polecenie lub ścieżkę programu.", Gtk.MessageType.WARNING)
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
        show_message("Autostart", f"Nie udało się zapisać pliku:\n{err}", Gtk.MessageType.WARNING)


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
            f"Zawartość kopii:\n"
            f"• autostart/*.desktop ({copied_count} wpisów)\n"
            f"• config.json",
        )
    except Exception as err:
        show_message(
            "Backup autostart",
            f"Nie udało się utworzyć backupu:\n{err}",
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
        show_message("Backup autostart", "Nie znaleziono żadnego backupu.", Gtk.MessageType.INFO)
        return

    question = Gtk.MessageDialog(
        transient_for=None,
        modal=True,
        message_type=Gtk.MessageType.QUESTION,
        buttons=Gtk.ButtonsType.YES_NO,
        text="Przywrócić najnowszy backup?",
    )
    question.format_secondary_text(
        f"Źródło: {latest}\n"
        "Przywróci pliki autostartu (*.desktop) do ~/.config/autostart oraz config.json."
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
            f"Przywrócono backup z:\n{latest}\n"
            f"Przywróconych wpisów autostartu: {restored_autostart}",
        )
    except Exception as err:
        show_message(
            "Backup autostart",
            f"Błąd podczas przywracania backupu:\n{err}",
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

    add_item = Gtk.MenuItem(label="➕  Dodaj aplikację do autostartu…")
    add_item.connect("activate", add_autostart_dialog)
    autostart_menu.append(add_item)

    open_item = Gtk.MenuItem(label="📁  Otwórz folder ~/.config/autostart")
    open_item.connect("activate", open_autostart_folder)
    autostart_menu.append(open_item)

    backup_sub_item = Gtk.MenuItem(label="Backup autostart")
    backup_sub_menu = Gtk.Menu()

    item_backup_now = Gtk.MenuItem(label="Utwórz backup teraz")
    item_backup_now.connect("activate", create_backup_now)
    backup_sub_menu.append(item_backup_now)

    item_restore_latest = Gtk.MenuItem(label="Przywróć najnowszy backup")
    item_restore_latest.connect("activate", restore_latest_backup)
    backup_sub_menu.append(item_restore_latest)

    item_open_backups = Gtk.MenuItem(label="Otwórz folder backupów")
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

        dot = "🟢" if info["enabled"] else "⚪"
        status_txt = "włączony" if info["enabled"] else "wyłączony"
        row = Gtk.MenuItem(label=f"{dot}  {info['name']} ({status_txt})")

        sub = Gtk.Menu()
        item_on = Gtk.MenuItem(label="Włącz przy starcie")
        item_on.set_sensitive(not info["enabled"])
        item_on.connect(
            "activate",
            lambda _w, p=path: set_autostart_enabled(p, True),
        )
        sub.append(item_on)

        item_off = Gtk.MenuItem(label="Wyłącz przy starcie")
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

    cleanup_item = Gtk.MenuItem(label="🧹  Czyszczenie dysku")
    cleanup_sub = Gtk.Menu()
    scan_item = Gtk.MenuItem(label="🔍  Skanuj (podgląd)")
    scan_item.connect("activate", scan_cleanup_dialog)
    cleanup_sub.append(scan_item)
    cleanup_item.set_submenu(cleanup_sub)
    disk_menu.append(cleanup_item)
    disk_menu.append(Gtk.SeparatorMenuItem())

    entries = sysmon.disk_partitions()

    if not entries:
        item = Gtk.MenuItem(label="Brak dostępnych partycji")
        disk_menu.append(item)
    else:
        for part in entries:
            dot = get_tier_dot(part["percent"])
            label = (
                f"{dot}  {part['mountpoint']} — "
                f"{part['used_gb']:.1f} / {part['total_gb']:.1f} GB ({part['percent']:.0f}%)"
            )
            item = Gtk.MenuItem(label=label)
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
            f"Proces {name} (PID {pid}) już nie istnieje.",
            Gtk.MessageType.INFO,
        )
    except PermissionError:
        show_message(
            "Brak uprawnień",
            f"Nie można wykonać akcji '{action_label}' dla {name} (PID {pid}).",
            Gtk.MessageType.WARNING,
        )
    except Exception as err:
        show_message(
            "Błąd",
            f"Nie udało się wykonać '{action_label}' dla PID {pid}:\n{err}",
            Gtk.MessageType.WARNING,
        )


def finish_check(result):
    state["busy"] = False

    if result["kind"] == "error":
        if state["country"]:
            update_status()
        else:
            status_item.set_label("Kraj/IP: błąd sprawdzania")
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
        f"{state['country']} — publiczny adres IP {state['ip']}",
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
                raise ValueError("Nie udało się odczytać kodu kraju.")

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

    refresh_network_traffic_menu()
    update_top_bar_label()
    refresh_firewall_status()
    refresh_firewall_report_menu()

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
            row_item.set_label("⚪  Brak procesów używających Swap")
            row_item.set_visible(index == 0)

    return True


def periodic_extras():
    refresh_network_traffic_menu()
    refresh_disks_menu()
    refresh_services_menu()
    refresh_autostart_menu()
    refresh_firewall_status()
    refresh_firewall_report_menu()
    check_new_network_popup()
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
    item = Gtk.MenuItem(label="🟢  Zbieranie danych…")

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


def append_inline_firewall_report(target_menu):
    """Wstawia sekcję Raportu ruchu bezpośrednio do menu (jak w Monitor CPU / RAM)."""
    target_menu.append(Gtk.SeparatorMenuItem())

    summary_item = Gtk.MenuItem(label="⚪  Raport: zbieranie danych…")
    summary_item.set_sensitive(False)
    target_menu.append(summary_item)
    ufw_report_summary_items.append(summary_item)

    row_group = []
    for _ in range(MAX_FW_REPORT_ROWS):
        r_item = Gtk.MenuItem(label="⚪  …")
        target_menu.append(r_item)
        row_group.append(r_item)
    ufw_report_rows.append(row_group)

    target_menu.append(Gtk.SeparatorMenuItem())


def build_firewall_menu():
    global firewall_status_item, firewall_profile_item

    firewall_menu = Gtk.Menu()

    firewall_status_item = Gtk.MenuItem(label="UFW: sprawdzanie…")
    firewall_menu.append(firewall_status_item)

    firewall_profile_item = Gtk.MenuItem(label="🟢  Profil: Dom")
    firewall_menu.append(firewall_profile_item)

    for pname in ("Dom", "Biuro", "Publiczny"):
        p_item = Gtk.MenuItem(label=f"Przełącz na: {pname}")
        p_item.connect("activate", lambda _w, p=pname: apply_ufw_profile(p, ask_confirm=True))
        firewall_menu.append(p_item)

    item_fw_mgr = Gtk.MenuItem(label="Profile i reguły (okno)…")
    item_fw_mgr.connect("activate", open_firewall_manager_dialog)
    firewall_menu.append(item_fw_mgr)

    item_fw_refresh = Gtk.MenuItem(label="Odśwież")
    item_fw_refresh.connect("activate", lambda _w: (refresh_firewall_status(), refresh_firewall_report_menu()))
    firewall_menu.append(item_fw_refresh)

    item_fw_restart = Gtk.MenuItem(label="Restartuj UFW")
    item_fw_restart.connect("activate", restart_ufw)
    firewall_menu.append(item_fw_restart)

    append_inline_firewall_report(firewall_menu)

    return firewall_menu


def _current_day_key():
    return datetime.date.today().strftime("%Y-%m-%d")


def _current_month_key():
    return datetime.date.today().strftime("%Y-%m")


def _get_default_route_interfaces():
    ifaces = []
    try:
        out = Path("/proc/net/route").read_text(encoding="utf-8", errors="replace")
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[0] != "lo":
                if parts[0] not in ifaces:
                    ifaces.append(parts[0])
    except OSError:
        pass
    return ifaces


def read_proc_net_dev():
    stats = {}
    try:
        raw = Path("/proc/net/dev").read_text(encoding="utf-8", errors="replace")
        for line in raw.splitlines()[2:]:
            if ":" not in line:
                continue
            iface_part, data_part = line.split(":", 1)
            iface = iface_part.strip()
            if not iface or iface == "lo":
                continue
            fields = data_part.split()
            if len(fields) >= 10:
                rx = int(fields[0])
                tx = int(fields[8])
                stats[iface] = (rx, tx)
    except (OSError, ValueError):
        pass
    return stats


def _select_interfaces(all_stats):
    configured = [i.strip() for i in NET_QUOTA.get("tracked_interfaces", []) if str(i).strip()]
    if configured:
        return [i for i in configured if i in all_stats]

    routed = _get_default_route_interfaces()
    active_routed = [i for i in routed if i in all_stats]
    if active_routed:
        return active_routed

    preferred = [
        i for i in all_stats.keys()
        if i.startswith(("wl", "en", "eth", "usb", "rndis", "tun", "wg", "ppp"))
    ]
    return preferred if preferred else list(all_stats.keys())


_last_net_log_ts = 0.0


def _sync_net_usage_periods():
    today_k = _current_day_key()
    month_k = _current_month_key()
    changed = False

    if NET_USAGE.get("day_key") != today_k:
        if NET_USAGE.get("day_key"):
            append_net_usage_log("day_close")
        NET_USAGE["day_key"] = today_k
        NET_USAGE["day_rx"] = 0
        NET_USAGE["day_tx"] = 0
        NET_USAGE["alarm_day_warned_80"] = False
        NET_USAGE["alarm_day_warned_100"] = False
        changed = True

    if NET_USAGE.get("month_key") != month_k:
        if NET_USAGE.get("month_key"):
            append_net_usage_log("month_close")
        NET_USAGE["month_key"] = month_k
        NET_USAGE["month_rx"] = 0
        NET_USAGE["month_tx"] = 0
        NET_USAGE["alarm_month_warned_80"] = False
        NET_USAGE["alarm_month_warned_100"] = False
        changed = True

    if changed:
        save_net_usage_state()
    return changed


def sample_network_traffic():
    global _net_session_baseline, _net_prev_sample, _net_session_rx, _net_session_tx

    _sync_net_usage_periods()
    all_stats = read_proc_net_dev()
    selected = _select_interfaces(all_stats)
    cur = {i: all_stats[i] for i in selected}

    if _net_session_baseline is None:
        _net_session_baseline = dict(cur)
        cur_boot = _read_boot_id()
        gap_rx = 0
        gap_tx = 0
        if cur_boot and _saved_boot_id == cur_boot and _saved_iface_counters:
            for iface, (rx, tx) in cur.items():
                if iface in _saved_iface_counters:
                    p_rx, p_tx = _saved_iface_counters[iface]
                    gap_rx += max(0, (rx - p_rx) if rx >= p_rx else rx)
                    gap_tx += max(0, (tx - p_tx) if tx >= p_tx else tx)
        elif cur_boot and cur_boot not in _counted_boot_ids:
            _counted_boot_ids.append(cur_boot)
            for iface, (rx, tx) in cur.items():
                gap_rx += max(0, rx)
                gap_tx += max(0, tx)

        _net_prev_sample = dict(cur)
        if gap_rx > 0 or gap_tx > 0:
            NET_USAGE["day_rx"] = int(NET_USAGE.get("day_rx", 0)) + gap_rx
            NET_USAGE["day_tx"] = int(NET_USAGE.get("day_tx", 0)) + gap_tx
            NET_USAGE["month_rx"] = int(NET_USAGE.get("month_rx", 0)) + gap_rx
            NET_USAGE["month_tx"] = int(NET_USAGE.get("month_tx", 0)) + gap_tx
            save_config()
        else:
            save_net_usage_state()

        return (
            _net_session_rx,
            _net_session_tx,
            int(NET_USAGE.get("day_rx", 0)),
            int(NET_USAGE.get("day_tx", 0)),
            int(NET_USAGE.get("month_rx", 0)),
            int(NET_USAGE.get("month_tx", 0)),
        )

    prev = _net_prev_sample or {}
    delta_rx_total = 0
    delta_tx_total = 0

    for iface, (rx, tx) in cur.items():
        if iface in prev:
            p_rx, p_tx = prev[iface]
            drx = (rx - p_rx) if rx >= p_rx else rx
            dtx = (tx - p_tx) if tx >= p_tx else tx
        else:
            drx = rx
            dtx = tx
        delta_rx_total += max(0, drx)
        delta_tx_total += max(0, dtx)

    _net_prev_sample = dict(cur)

    if delta_rx_total > 0 or delta_tx_total > 0:
        global _last_net_log_ts
        _net_session_rx += delta_rx_total
        _net_session_tx += delta_tx_total
        NET_USAGE["day_rx"] = int(NET_USAGE.get("day_rx", 0)) + delta_rx_total
        NET_USAGE["day_tx"] = int(NET_USAGE.get("day_tx", 0)) + delta_tx_total
        NET_USAGE["month_rx"] = int(NET_USAGE.get("month_rx", 0)) + delta_rx_total
        NET_USAGE["month_tx"] = int(NET_USAGE.get("month_tx", 0)) + delta_tx_total
        save_config()
        now_ts = datetime.datetime.now().timestamp()
        if now_ts - _last_net_log_ts >= 300:
            _last_net_log_ts = now_ts
            append_net_usage_log("periodic")

    return (
        _net_session_rx,
        _net_session_tx,
        int(NET_USAGE.get("day_rx", 0)),
        int(NET_USAGE.get("day_tx", 0)),
        int(NET_USAGE.get("month_rx", 0)),
        int(NET_USAGE.get("month_tx", 0)),
    )


def _quota_pct_and_dot(used_bytes, limit_gb, alarm_pct):
    if not limit_gb or limit_gb <= 0:
        return None, "🟢"
    limit_bytes = float(limit_gb) * (1024 ** 3)
    pct = (float(used_bytes) / limit_bytes) * 100.0
    warn_at = float(alarm_pct or 80.0)
    if pct >= 100.0:
        dot = "🔴"
    elif pct >= warn_at:
        dot = "🟠"
    elif pct >= warn_at * 0.75:
        dot = "🟡"
    else:
        dot = "🟢"
    return pct, dot


def _show_quota_warning_popup(period_label, used_bytes, limit_gb, pct, is_exceeded):
    used_str = format_bytes(used_bytes)
    limit_str = f"{limit_gb:.2f} GB"
    title = "Quota danych przekroczona!" if is_exceeded else "Alarm quoty danych!"
    msg = (
        f"Okres: {period_label}\n"
        f"Wykorzystano: {used_str} z {limit_str} ({pct:.1f}%)\n"
        f"Próg alarmu: {float(NET_QUOTA.get('alarm_percent', 80.0)):.0f}%\n\n"
        "Sprawdź transfer na hotspotzie smartfona, aby uniknąć przekroczenia pakietu."
    )
    show_message(title, msg, Gtk.MessageType.WARNING)


def evaluate_quota_alarms(day_total, month_total):
    alarm_pct = float(NET_QUOTA.get("alarm_percent", 80.0))
    daily_gb = float(NET_QUOTA.get("daily_limit_gb", 0.0))
    monthly_gb = float(NET_QUOTA.get("monthly_limit_gb", 0.0))

    max_pct = 0.0
    any_alarm = False
    any_exceeded = False

    if daily_gb > 0:
        d_pct, _ = _quota_pct_and_dot(day_total, daily_gb, alarm_pct)
        if d_pct is not None:
            max_pct = max(max_pct, d_pct)
            if d_pct >= alarm_pct:
                any_alarm = True
            if d_pct >= 100.0:
                any_exceeded = True
                if not NET_USAGE.get("alarm_day_warned_100"):
                    NET_USAGE["alarm_day_warned_100"] = True
                    NET_USAGE["alarm_day_warned_80"] = True
                    save_config()
                    GLib.idle_add(_show_quota_warning_popup, "Dzienny", day_total, daily_gb, d_pct, True)
            elif d_pct >= alarm_pct and not NET_USAGE.get("alarm_day_warned_80"):
                NET_USAGE["alarm_day_warned_80"] = True
                save_config()
                GLib.idle_add(_show_quota_warning_popup, "Dzienny", day_total, daily_gb, d_pct, False)

    if monthly_gb > 0:
        m_pct, _ = _quota_pct_and_dot(month_total, monthly_gb, alarm_pct)
        if m_pct is not None:
            max_pct = max(max_pct, m_pct)
            if m_pct >= alarm_pct:
                any_alarm = True
            if m_pct >= 100.0:
                any_exceeded = True
                if not NET_USAGE.get("alarm_month_warned_100"):
                    NET_USAGE["alarm_month_warned_100"] = True
                    NET_USAGE["alarm_month_warned_80"] = True
                    save_config()
                    GLib.idle_add(_show_quota_warning_popup, "Miesięczny", month_total, monthly_gb, m_pct, True)
            elif m_pct >= alarm_pct and not NET_USAGE.get("alarm_month_warned_80"):
                NET_USAGE["alarm_month_warned_80"] = True
                save_config()
                GLib.idle_add(_show_quota_warning_popup, "Miesięczny", month_total, monthly_gb, m_pct, False)

    state["quota_alarm"] = any_alarm
    state["quota_exceeded"] = any_exceeded
    state["quota_max_pct"] = max_pct


def refresh_network_traffic_menu(_item=None):
    sess_rx, sess_tx, day_rx, day_tx, month_rx, month_tx = sample_network_traffic()
    day_total = day_rx + day_tx
    month_total = month_rx + month_tx

    evaluate_quota_alarms(day_total, month_total)

    daily_gb = float(NET_QUOTA.get("daily_limit_gb", 0.0))
    monthly_gb = float(NET_QUOTA.get("monthly_limit_gb", 0.0))
    alarm_pct = float(NET_QUOTA.get("alarm_percent", 80.0))

    d_pct, d_dot = _quota_pct_and_dot(day_total, daily_gb, alarm_pct)
    m_pct, m_dot = _quota_pct_and_dot(month_total, monthly_gb, alarm_pct)

    if state.get("quota_exceeded"):
        top_dot = "🔴"
    elif state.get("quota_alarm"):
        top_dot = "🟠"
    else:
        top_dot = "🟢"

    if net_session_item:
        net_session_item.set_label(
            f"📶  Sesja: ↓ {format_bytes(sess_rx)}  ↑ {format_bytes(sess_tx)}"
        )

    if net_day_item:
        if daily_gb > 0 and d_pct is not None:
            net_day_item.set_label(
                f"{d_dot}  Dziś: {format_bytes(day_total)} / {daily_gb:.1f} GB ({d_pct:.0f}%) "
                f"[↓{format_bytes(day_rx)} ↑{format_bytes(day_tx)}]"
            )
        else:
            net_day_item.set_label(
                f"🟢  Dziś: {format_bytes(day_total)} [↓{format_bytes(day_rx)} ↑{format_bytes(day_tx)}]"
            )

    if net_month_item:
        if monthly_gb > 0 and m_pct is not None:
            net_month_item.set_label(
                f"{m_dot}  Miesiąc: {format_bytes(month_total)} / {monthly_gb:.1f} GB ({m_pct:.0f}%) "
                f"[↓{format_bytes(month_rx)} ↑{format_bytes(month_tx)}]"
            )
        else:
            net_month_item.set_label(
                f"🟢  Miesiąc: {format_bytes(month_total)} [↓{format_bytes(month_rx)} ↑{format_bytes(month_tx)}]"
            )

    if net_quota_summary_item:
        m_txt = f"{monthly_gb:.1f} GB" if monthly_gb > 0 else "brak"
        net_quota_summary_item.set_label(
            f"{top_dot}  Quota: {daily_gb:.1f} GB/dzień | {m_txt}/mies. | alarm {alarm_pct:.0f}%"
        )

    update_top_bar_label()


def open_network_quota_dialog(_item=None):
    dialog = Gtk.Dialog(
        title="Quota i monitoring transferu danych",
        transient_for=None,
        modal=True,
    )
    dialog.add_button("Anuluj", Gtk.ResponseType.CANCEL)
    save_btn = dialog.add_button("Zapisz", Gtk.ResponseType.OK)
    save_btn.get_style_context().add_class("suggested-action")
    dialog.set_default_size(440, 250)

    content = dialog.get_content_area()
    content.set_spacing(10)
    content.set_margin_top(12)
    content.set_margin_bottom(12)
    content.set_margin_start(12)
    content.set_margin_end(12)

    grid = Gtk.Grid(column_spacing=10, row_spacing=10)

    sp_daily = Gtk.SpinButton.new_with_range(0.0, 10000.0, 0.5)
    sp_daily.set_digits(1)
    sp_daily.set_value(float(NET_QUOTA.get("daily_limit_gb", 3.0)))

    sp_monthly = Gtk.SpinButton.new_with_range(0.0, 100000.0, 1.0)
    sp_monthly.set_digits(1)
    sp_monthly.set_value(float(NET_QUOTA.get("monthly_limit_gb", 0.0)))

    sp_alarm = Gtk.SpinButton.new_with_range(10.0, 100.0, 5.0)
    sp_alarm.set_digits(0)
    sp_alarm.set_value(float(NET_QUOTA.get("alarm_percent", 80.0)))

    ent_ifaces = Gtk.Entry(placeholder_text="auto (puste = aktywny interfejs)")
    ent_ifaces.set_text(", ".join(NET_QUOTA.get("tracked_interfaces", [])))

    chk_reset_alerts = Gtk.CheckButton(label="Zresetuj flagi ostrzeżeń po zapisie")
    chk_reset_alerts.set_active(True)

    rows = [
        ("Limit dzienny (GB, 0 = wył.):", sp_daily),
        ("Limit miesięczny (GB, 0 = wył.):", sp_monthly),
        ("Próg alarmu (%):", sp_alarm),
        ("Interfejsy (np. wlo1, usb0):", ent_ifaces),
    ]
    for idx, (lbl_txt, widget) in enumerate(rows):
        grid.attach(Gtk.Label(label=lbl_txt, xalign=0), 0, idx, 1, 1)
        grid.attach(widget, 1, idx, 1, 1)

    hint = Gtk.Label(
        label="Przy przekroczeniu progu alarmu zmienia się kolor diody (🟠 / 🔴) i pojawia się popup.",
        xalign=0,
    )
    hint.set_line_wrap(True)

    content.pack_start(grid, False, False, 0)
    content.pack_start(hint, False, False, 0)
    content.pack_start(chk_reset_alerts, False, False, 0)
    dialog.show_all()

    resp = dialog.run()
    new_daily = float(sp_daily.get_value())
    new_monthly = float(sp_monthly.get_value())
    new_alarm = float(sp_alarm.get_value())
    raw_ifaces = ent_ifaces.get_text().strip()
    reset_alerts = chk_reset_alerts.get_active()
    dialog.destroy()

    if resp != Gtk.ResponseType.OK:
        return

    NET_QUOTA["daily_limit_gb"] = new_daily
    NET_QUOTA["monthly_limit_gb"] = new_monthly
    NET_QUOTA["alarm_percent"] = new_alarm
    NET_QUOTA["tracked_interfaces"] = [
        x.strip() for x in raw_ifaces.split(",") if x.strip()
    ]

    if reset_alerts:
        NET_USAGE["alarm_day_warned_80"] = False
        NET_USAGE["alarm_day_warned_100"] = False
        NET_USAGE["alarm_month_warned_80"] = False
        NET_USAGE["alarm_month_warned_100"] = False

    save_config()
    refresh_network_traffic_menu()
    show_message("Quota sieci", "Zapisano ustawienia quoty i alarmu transferu.")


def reset_daily_net_usage(_item=None):
    _sync_net_usage_periods()
    NET_USAGE["day_rx"] = 0
    NET_USAGE["day_tx"] = 0
    NET_USAGE["alarm_day_warned_80"] = False
    NET_USAGE["alarm_day_warned_100"] = False
    save_config()
    refresh_network_traffic_menu()
    show_message("Transfer danych", "Zresetowano licznik dzienny.")


def reset_monthly_net_usage(_item=None):
    append_net_usage_log("reset_month")
    _sync_net_usage_periods()
    NET_USAGE["month_rx"] = 0
    NET_USAGE["month_tx"] = 0
    NET_USAGE["alarm_month_warned_80"] = False
    NET_USAGE["alarm_month_warned_100"] = False
    save_config()
    refresh_network_traffic_menu()
    show_message("Transfer danych", "Zresetowano licznik miesięczny.")


def open_network_log(_item=None):
    append_net_usage_log("manual_view")
    run_command(["xdg-open", str(NET_LOG_FILE)], timeout=5)


def on_app_quit(_item=None):
    try:
        sample_network_traffic()
        save_config()
        append_net_usage_log("stop")
    except Exception:
        pass
    Gtk.main_quit()


def build_menu():
    global status_item, memory_summary_item, swap_rows, disk_menu, services_menu, autostart_menu

    menu = Gtk.Menu()

    status_item = Gtk.MenuItem(label="Kraj/IP: sprawdzanie…")
    menu.append(status_item)

    item_check = Gtk.MenuItem(label="Sprawdź teraz")
    item_check.connect("activate", start_check)
    menu.append(item_check)

    global net_session_item, net_day_item, net_month_item, net_quota_summary_item
    network_item = Gtk.MenuItem(label="Sieć")
    network_menu = Gtk.Menu()

    net_session_item = Gtk.MenuItem(label="📶  Sesja: ↓ 0 B  ↑ 0 B")
    network_menu.append(net_session_item)

    net_day_item = Gtk.MenuItem(label="🟢  Dziś: 0 B")
    network_menu.append(net_day_item)

    net_month_item = Gtk.MenuItem(label="🟢  Miesiąc: 0 B")
    network_menu.append(net_month_item)

    net_quota_summary_item = Gtk.MenuItem(label="🟢  Quota: 3.0 GB/dzień | alarm 80%")
    network_menu.append(net_quota_summary_item)

    item_quota_cfg = Gtk.MenuItem(label="⚙️  Ustaw quotę i alarm…")
    item_quota_cfg.connect("activate", open_network_quota_dialog)
    network_menu.append(item_quota_cfg)

    item_reset_day = Gtk.MenuItem(label="🔄  Resetuj licznik dzienny")
    item_reset_day.connect("activate", reset_daily_net_usage)
    network_menu.append(item_reset_day)

    item_reset_month = Gtk.MenuItem(label="🔄  Resetuj licznik miesięczny")
    item_reset_month.connect("activate", reset_monthly_net_usage)
    network_menu.append(item_reset_month)

    item_open_net_log = Gtk.MenuItem(label="📄  Otwórz log transferu (MB)")
    item_open_net_log.connect("activate", open_network_log)
    network_menu.append(item_open_net_log)

    network_menu.append(Gtk.SeparatorMenuItem())

    item_diag = Gtk.MenuItem(label="Diagnostyka sieci")
    item_diag.connect("activate", network_diagnostics)
    network_menu.append(item_diag)

    item_wifi = Gtk.MenuItem(label="Połącz ponownie Wi-Fi")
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

    memory_summary_item = Gtk.MenuItem(label="RAM: —  |  Swap: —")
    resource_menu.append(memory_summary_item)

    item_flush_swap = Gtk.MenuItem(label="♻️  Zwolnij Swap (swapoff / swapon)")
    item_flush_swap.connect("activate", flush_swap)
    resource_menu.append(item_flush_swap)

    resource_menu.append(Gtk.SeparatorMenuItem())

    cpu_heading = Gtk.MenuItem(label=f"Największe użycie CPU (rdzeni: {sysmon.cpu_count})")
    cpu_heading.set_sensitive(False)
    resource_menu.append(cpu_heading)

    for index in range(5):
        resource_menu.append(build_process_row(f"cpu_{index}"))

    ram_heading = Gtk.MenuItem(label="Największe użycie RAM")
    ram_heading.set_sensitive(False)
    resource_menu.append(ram_heading)

    for index in range(5):
        resource_menu.append(build_process_row(f"ram_{index}"))

    swap_heading = Gtk.MenuItem(label="Największe użycie Swap")
    swap_heading.set_sensitive(False)
    resource_menu.append(swap_heading)

    swap_rows = []
    for _ in range(5):
        srow = Gtk.MenuItem(label="⚪  Zbieranie danych Swap…")
        resource_menu.append(srow)
        swap_rows.append(srow)

    resource_item.set_submenu(resource_menu)
    menu.append(resource_item)

    disk_item = Gtk.MenuItem(label="Dyski")
    disk_menu = Gtk.Menu()
    disk_item.set_submenu(disk_menu)
    menu.append(disk_item)

    services_item = Gtk.MenuItem(label="Usługi")
    services_menu = Gtk.Menu()
    services_item.set_submenu(services_menu)
    menu.append(services_item)

    autostart_item = Gtk.MenuItem(label="Autostart")
    autostart_menu = Gtk.Menu()
    autostart_item.set_submenu(autostart_menu)
    menu.append(autostart_item)

    item_quit = Gtk.MenuItem(label="Wyjście")
    item_quit.connect("activate", on_app_quit)
    menu.append(item_quit)

    refresh_network_traffic_menu()
    refresh_disks_menu()
    refresh_services_menu()
    refresh_autostart_menu()
    refresh_firewall_status()
    refresh_firewall_report_menu()

    menu.show_all()
    return menu


def build_ufw_indicator_menu():
    global ufw_ind_status_item, ufw_ind_profile_item

    menu = Gtk.Menu()

    ufw_ind_status_item = Gtk.MenuItem(label="UFW: sprawdzanie…")
    menu.append(ufw_ind_status_item)

    ufw_ind_profile_item = Gtk.MenuItem(label="🟢  Profil: Dom")
    menu.append(ufw_ind_profile_item)

    append_inline_firewall_report(menu)

    for pname in ("Dom", "Biuro", "Publiczny"):
        p_item = Gtk.MenuItem(label=f"Profil: {pname}")
        p_item.connect("activate", lambda _w, p=pname: apply_ufw_profile(p, ask_confirm=True))
        menu.append(p_item)

    item_mgr = Gtk.MenuItem(label="Reguły i profile (okno)…")
    item_mgr.connect("activate", open_firewall_manager_dialog)
    menu.append(item_mgr)

    menu.append(Gtk.SeparatorMenuItem())

    item_fw_refresh = Gtk.MenuItem(label="Odśwież status UFW")
    item_fw_refresh.connect("activate", lambda _w: (refresh_firewall_status(), refresh_firewall_report_menu()))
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
    sample_network_traffic()
    append_net_usage_log("start")
    signal.signal(signal.SIGINT, lambda *_a: on_app_quit())
    signal.signal(signal.SIGTERM, lambda *_a: on_app_quit())
    if hasattr(GLib, "unix_signal_add"):
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGINT, lambda *_a: (on_app_quit(), False)[1])
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGTERM, lambda *_a: (on_app_quit(), False)[1])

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
    refresh_firewall_report_menu()
    check_new_network_popup()

    start_check()
    GLib.timeout_add_seconds(CHECK_INTERVAL_SECONDS, periodic_check)

    sysmon.cpu_percent()
    sysmon.sample_processes_baseline()

    GLib.timeout_add_seconds(2, refresh_resource_monitor)
    GLib.timeout_add_seconds(15, periodic_extras)

    Gtk.main()


if __name__ == "__main__":
    main()
