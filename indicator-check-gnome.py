#!/usr/bin/env python3

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("AyatanaAppIndicator3", "0.1")

from gi.repository import Gtk, Gdk, AyatanaAppIndicator3, GLib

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
    "dns_profile": "VPN",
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

# Sekcje raportu UFW osadzone bezpośrednio w menu:
# - Ostatnie 5 zablokowanych połączeń + link do pełnego logu blokad
# - Top 5 aktywnych połączeń (OK) najbardziej obciążających łącze + link do pełnej listy
MAX_FW_BLOCK_ROWS = 5
MAX_FW_OK_ROWS = 5
UFW_BLOCK_LOG_VIEW = CONFIG_DIR / "ufw_blocked_report.log"
UFW_OK_LOG_VIEW = CONFIG_DIR / "ufw_active_connections.log"

ufw_block_summary_items = []
ufw_block_rows = []
ufw_ok_summary_items = []
ufw_ok_rows = []
_fw_report_busy = False
_fw_last_blocked_all = []
_fw_last_ok_all = []
_fw_last_total_events = 0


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
            custom_dns = data.get("custom_dns_profiles")
            if isinstance(custom_dns, dict):
                for cname, cdef in custom_dns.items():
                    if isinstance(cname, str) and cname.strip() and isinstance(cdef, dict):
                        srvs = cdef.get("servers")
                        if isinstance(srvs, list):
                            clean_srvs = [str(s).strip() for s in srvs if str(s).strip()]
                        else:
                            clean_srvs = []
                        is_rev = bool(cdef.get("revert", False))
                        if is_rev or clean_srvs:
                            DNS_PROFILES[cname.strip()] = {
                                "label": str(cdef.get("label") or cname.strip()),
                                "servers": clean_srvs,
                                "revert": is_rev,
                                "custom": True,
                            }
            dprof = data.get("dns_profile")
            if isinstance(dprof, str) and dprof in DNS_PROFILES:
                state["dns_profile"] = dprof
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
    custom_dns_payload = {
        k: {
            "label": v.get("label", k),
            "servers": list(v.get("servers", [])),
            "revert": bool(v.get("revert", False)),
        }
        for k, v in DNS_PROFILES.items()
        if v.get("custom")
    }
    payload = {
        "monitored_services": MONITORED_SERVICES,
        "check_interval_seconds": CHECK_INTERVAL_SECONDS,
        "country_flags": COUNTRY_FLAGS_MAP,
        "ufw_profile": state.get("ufw_profile", "Dom"),
        "dns_profile": state.get("dns_profile", "VPN"),
        "custom_dns_profiles": custom_dns_payload,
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


_prev_conn_bytes = {}
_prev_conn_sample_ts = 0.0
_host_cache = {}
_host_lookup_inflight = set()
_host_cache_lock = threading.Lock()

KNOWN_HOST_LABELS = {
    "8.8.8.8": "dns.google",
    "8.8.4.4": "dns.google",
    "2001:4860:4860::8888": "dns.google",
    "2001:4860:4860::8844": "dns.google",
    "1.1.1.1": "one.one.one.one (CF)",
    "1.0.0.1": "one.one.one.one (CF)",
    "2606:4700:4700::1111": "one.one.one.one (CF)",
    "2606:4700:4700::1001": "one.one.one.one (CF)",
    "9.9.9.9": "dns.quad9",
    "149.112.112.112": "dns.quad9",
    "149.112.112.11": "dns.quad9",
    "2620:fe::fe": "dns.quad9",
    "2620:fe::9": "dns.quad9",
    "185.199.109.215": "github.com",
    "140.82.112.25": "github.com",
    "151.101.193.91": "fastly-cdn",
    "151.101.65.91": "fastly-cdn",
    "34.149.226.178": "google-cloud",
    "34.107.243.93": "google-cloud",
}


def _normalize_ip_str(ip_str):
    if not ip_str:
        return ""
    s = ip_str.strip().strip("[]")
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return s


def _lookup_ptr_worker(norm_ip):
    resolved = ""
    try:
        host, _, _ = socket.gethostbyaddr(norm_ip)
        if host:
            resolved = host.strip(".")
    except Exception:
        resolved = ""
    with _host_cache_lock:
        _host_cache[norm_ip] = resolved
        _host_lookup_inflight.discard(norm_ip)


def _resolve_server_label(raw_ip, include_ip_in_parens=True):
    """Zwraca czytelną nazwę serwera/DNS/LAN dla podanego IP (z cachem PTR w tle)."""
    norm_ip = _normalize_ip_str(raw_ip)
    if not norm_ip or norm_ip == "-":
        return "-"

    try:
        ip_obj = ipaddress.ip_address(norm_ip)
        if ip_obj.is_link_local:
            return f"LAN-linklocal ({norm_ip})" if include_ip_in_parens else "LAN-linklocal"
        if ip_obj.is_multicast:
            return f"LAN-multicast ({norm_ip})" if include_ip_in_parens else "LAN-multicast"
        if ip_obj.is_private:
            return f"LAN ({norm_ip})" if include_ip_in_parens else "LAN"
    except ValueError:
        pass

    if norm_ip in KNOWN_HOST_LABELS:
        kname = KNOWN_HOST_LABELS[norm_ip]
        return f"{kname} ({norm_ip})" if include_ip_in_parens else kname

    # Sprawdź wariant pełnego/skróconego IPv6 w KNOWN_HOST_LABELS
    for k_ip, k_name in KNOWN_HOST_LABELS.items():
        if _normalize_ip_str(k_ip) == norm_ip:
            return f"{k_name} ({norm_ip})" if include_ip_in_parens else k_name

    with _host_cache_lock:
        cached = _host_cache.get(norm_ip)
        if cached is not None:
            if cached:
                return f"{cached} ({norm_ip})" if include_ip_in_parens else cached
            return norm_ip
        if norm_ip not in _host_lookup_inflight:
            _host_lookup_inflight.add(norm_ip)
            threading.Thread(target=_lookup_ptr_worker, args=(norm_ip,), daemon=True).start()

    return norm_ip


def _parse_ss_traffic_bytes(ext_line):
    """Wyciąga łączną liczbę bajtów (bytes_sent + bytes_received / bytes_acked) z ss -tinup."""
    total_b = 0
    for m in re.finditer(r"\b(?:bytes_sent|bytes_received|bytes_acked):(\d+)", ext_line or ""):
        try:
            total_b += int(m.group(1))
        except ValueError:
            pass
    return total_b


def _extract_proc_names(text_blob):
    names = []
    for m in re.finditer(r'"([^"]+)"', text_blob or ""):
        n = m.group(1).strip()
        if n and n not in names:
            names.append(n)
    return names


def _collect_firewall_report_worker():
    global _fw_report_busy, _fw_last_blocked_all, _fw_last_ok_all, _fw_last_total_events
    global _prev_conn_bytes, _prev_conn_sample_ts
    try:
        now_ts = datetime.datetime.now().timestamp()
        dt = max(0.5, now_ts - _prev_conn_sample_ts) if _prev_conn_sample_ts > 0 else 2.0

        # 1. Logi UFW BLOCK (najnowsze na końcu pliku -> odwracamy)
        ordered_logs = []
        seen_log_lines = set()

        for log_path in ("/var/log/ufw.log", "/var/log/syslog"):
            try:
                p = Path(log_path)
                if p.exists() and os.access(p, os.R_OK):
                    for line in p.read_text(encoding="utf-8", errors="replace").splitlines()[-1500:]:
                        if "UFW BLOCK" in line:
                            s = line.strip()
                            if s not in seen_log_lines:
                                seen_log_lines.add(s)
                                ordered_logs.append(s)
            except OSError:
                continue

        if shutil.which("journalctl"):
            j_code, j_out = run_command(["journalctl", "-k", "--no-pager", "-n", "600"], timeout=5)
            if j_code == 0 and j_out:
                for line in j_out.splitlines():
                    if "UFW BLOCK" in line:
                        s = line.strip()
                        if s not in seen_log_lines:
                            seen_log_lines.add(s)
                            ordered_logs.append(s)

        blocked_agg = {}
        blocked_ips = set()

        for seq_idx, line in enumerate(ordered_logs):
            kv = dict(re.findall(r"\b([A-Z]+)=([^\s]+)", line))
            proto = kv.get("PROTO", "-")
            dpt = kv.get("DPT", "-")
            spt = kv.get("SPT", "-")
            src_ip = _normalize_ip_str(kv.get("SRC", "-"))
            if src_ip and src_ip != "-":
                blocked_ips.add(src_ip)

            if dpt.isdigit() and int(dpt) >= 32768 and spt.isdigit() and int(spt) in KNOWN_PORTS:
                port_col = f"{dpt}<-{KNOWN_PORTS[int(spt)]}"
            else:
                port_col = dpt + _port_service_label(dpt, proto)

            if src_ip not in blocked_agg:
                blocked_agg[src_ip] = {
                    "count": 0,
                    "seq": seq_idx,
                    "line": line,
                    "protos": [],
                    "ports": [],
                }
            entry = blocked_agg[src_ip]
            entry["count"] += 1
            entry["seq"] = seq_idx
            entry["line"] = line
            if proto != "-" and proto not in entry["protos"]:
                entry["protos"].append(proto)
            if port_col != "-" and port_col not in entry["ports"]:
                entry["ports"].append(port_col)

        # 2. Aktywne połączenia TCP i UDP (Chrome używa zarówno TCP 443 jak i UDP 443 QUIC!)
        _, ss_out = run_command(["ss", "-tunap", "-i"], timeout=6)
        ok_agg = {}
        cur_conn_bytes = {}
        raw_lines = (ss_out or "").splitlines()
        i = 0
        while i < len(raw_lines):
            sl = raw_lines[i]
            ext_info = ""
            if i + 1 < len(raw_lines) and raw_lines[i + 1].startswith((" ", "\t")):
                ext_info = raw_lines[i + 1]
                i += 2
            else:
                i += 1

            parts = sl.split()
            if len(parts) < 5:
                continue
            proto = parts[0].upper()
            if proto not in ("TCP", "UDP"):
                continue

            state_col = parts[1].upper() if len(parts) >= 6 else ""
            if state_col in ("LISTEN", "UNCONN"):
                continue

            if len(parts) >= 6 and ":" in parts[4] and ":" in parts[5]:
                local_addr = parts[4]
                peer_addr = parts[5]
            else:
                local_addr = parts[3]
                peer_addr = parts[4]

            m_loc = re.match(r"^(?:\[([^\]]+)\]|([^:%]+)(?:%[^:]+)?):([0-9]+)$", local_addr)
            m_rem = re.match(r"^(?:\[([^\]]+)\]|([^:%]+)(?:%[^:]+)?):([0-9]+|\*)$", peer_addr)

            lport = m_loc.group(3) if m_loc else "-"
            rip_raw = (m_rem.group(1) or m_rem.group(2)) if m_rem else peer_addr
            rip = _normalize_ip_str(rip_raw)
            rport = m_rem.group(3) if m_rem else "-"

            if rip in ("*", "0.0.0.0", "::", "127.0.0.1", "::1", "-"):
                continue

            if rip in blocked_ips:
                continue

            procs = _extract_proc_names(sl + " " + ext_info)
            prog_str = ", ".join(procs) if procs else "system"

            port_col = (
                (rport + _port_service_label(rport, proto))
                if rport not in ("-", "*")
                else (lport + _port_service_label(lport, proto))
            )
            traffic_bytes = _parse_ss_traffic_bytes(ext_info)
            sock_id = (prog_str, proto, lport, rip, rport)
            cur_conn_bytes[sock_id] = traffic_bytes

            prev_b = _prev_conn_bytes.get(sock_id, traffic_bytes)
            delta_b = max(0, traffic_bytes - prev_b)

            if rip not in ok_agg:
                ok_agg[rip] = {
                    "programs": [],
                    "protos": [],
                    "ports": [],
                    "program": prog_str,
                    "proto": proto,
                    "port": port_col,
                    "addr": rip,
                    "bytes": 0,
                    "delta_bytes": 0,
                    "rate_bps": 0.0,
                    "conns": 0,
                }
            agg_entry = ok_agg[rip]
            for p_name in (procs or ["system"]):
                if p_name not in agg_entry["programs"]:
                    agg_entry["programs"].append(p_name)
            if proto not in agg_entry["protos"]:
                agg_entry["protos"].append(proto)
            if port_col not in agg_entry["ports"]:
                agg_entry["ports"].append(port_col)

            agg_entry["program"] = ", ".join(agg_entry["programs"])
            agg_entry["proto"] = "/".join(agg_entry["protos"])
            agg_entry["port"] = ", ".join(agg_entry["ports"][:2]) + ("…" if len(agg_entry["ports"]) > 2 else "")
            agg_entry["bytes"] += traffic_bytes
            agg_entry["delta_bytes"] += delta_b
            agg_entry["rate_bps"] += delta_b / dt
            agg_entry["conns"] += 1

        _prev_conn_bytes = cur_conn_bytes
        _prev_conn_sample_ts = now_ts

        blocked_list = []
        for b_src, info in blocked_agg.items():
            ts_match = re.match(
                r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})",
                info["line"],
            )
            ts_str = ts_match.group(1) if ts_match else ""
            proto_str = "/".join(info["protos"]) if info["protos"] else "-"
            ports_str = ", ".join(info["ports"][:2]) + ("…" if len(info["ports"]) > 2 else "") if info["ports"] else "-"
            server_name = _resolve_server_label(b_src, include_ip_in_parens=True)
            blocked_list.append({
                "seq": info["seq"],
                "ts": ts_str,
                "count": info["count"],
                "proto": proto_str,
                "port": ports_str,
                "addr": b_src,
                "server": server_name,
                "raw": info["line"],
            })
        blocked_list.sort(key=lambda x: x["seq"], reverse=True)

        ok_list = []
        for raw_item in sorted(
            ok_agg.values(),
            key=lambda x: (x["rate_bps"], x["bytes"], x["conns"], x["program"]),
            reverse=True,
        ):
            item_copy = dict(raw_item)
            item_copy["server"] = _resolve_server_label(raw_item["addr"], include_ip_in_parens=False)
            ok_list.append(item_copy)

        try:
            UFW_BLOCK_LOG_VIEW.parent.mkdir(parents=True, exist_ok=True)
            b_lines = [
                f"=== Pełny raport zablokowanych połączeń UFW (łącznie zdarzeń: {len(ordered_logs)}, unikalnych: {len(blocked_list)}) ==="
            ]
            for item in blocked_list:
                b_lines.append(
                    f"{item['ts']} | ({item['count']}x) | {item['server']} | {item['proto']} :{item['port']}"
                )
            if ordered_logs:
                b_lines.append("\n=== Ostatnie surowe wpisy UFW BLOCK (najnowsze na górze) ===")
                for raw_l in reversed(ordered_logs[-100:]):
                    b_lines.append(raw_l)
            UFW_BLOCK_LOG_VIEW.write_text("\n".join(b_lines) + "\n", encoding="utf-8")

            o_lines = [f"=== Pełny raport aktywnych połączeń OK (połączeń: {len(ok_list)}) ==="]
            for item in ok_list:
                rate_txt = f"{format_bytes(item['rate_bps'])}/s" if item["rate_bps"] >= 1 else "0 B/s"
                traf_txt = format_bytes(item["bytes"]) if item["bytes"] > 0 else f"{item['conns']} poł."
                o_lines.append(
                    f"{item['server']} ({item['addr']}) | {item['program']} | {rate_txt} ({traf_txt}) | {item['proto']} :{item['port']}"
                )
            UFW_OK_LOG_VIEW.write_text("\n".join(o_lines) + "\n", encoding="utf-8")
        except OSError:
            pass

        _fw_last_blocked_all = blocked_list
        _fw_last_ok_all = ok_list
        _fw_last_total_events = len(ordered_logs)

        GLib.idle_add(_apply_firewall_report_to_menu)
    finally:
        _fw_report_busy = False


def _set_menu_item_text(item, text):
    """Wymusza aktualizację etykiety w libdbusmenu / AyatanaAppIndicator3 nawet przy otwartym menu."""
    if item.get_label() != text:
        item.set_label(text)
    child = item.get_child()
    if isinstance(child, Gtk.Label) and child.get_text() != text:
        child.set_text(text)


def _apply_firewall_report_to_menu():
    blocked_list = _fw_last_blocked_all
    ok_list = _fw_last_ok_all
    total_events = _fw_last_total_events

    now_hms = datetime.datetime.now().strftime("%H:%M:%S")
    b_dot = "🔴" if total_events > 0 else "🟢"
    b_summary = f"{b_dot}  Ostatnie 5 blokad ({total_events} zdarzeń) • {now_hms}"
    for s_item in ufw_block_summary_items:
        _set_menu_item_text(s_item, b_summary)

    for row_group in ufw_block_rows:
        for idx, item in enumerate(row_group):
            if idx < len(blocked_list):
                r = blocked_list[idx]
                port_part = f":{r['port']}" if r["port"] != "-" else ""
                cnt_part = f" ({r['count']}x)" if r.get("count", 1) > 1 else ""
                # Czerwona kropka 🔴 oznacza blokadę — nie powtarzamy słowa BLOCK w każdym wierszu
                _set_menu_item_text(
                    item,
                    f"🔴  {r['server']}  •  {r['proto']} {port_part}{cnt_part}",
                )
                item.show()
            else:
                if idx == 0:
                    _set_menu_item_text(item, "⚪  Brak zablokowanych połączeń")
                    item.show()
                else:
                    item.hide()

    o_summary = f"🟢  Top 5 połączeń (obciążenie łącza: {len(ok_list)}) • {now_hms}"
    for s_item in ufw_ok_summary_items:
        _set_menu_item_text(s_item, o_summary)

    for row_group in ufw_ok_rows:
        for idx, item in enumerate(row_group):
            if idx < len(ok_list):
                r = ok_list[idx]
                port_part = f":{r['port']}" if r["port"] != "-" else ""
                if r["rate_bps"] >= 1024:
                    traf_str = f"{format_bytes(r['rate_bps'])}/s ({format_bytes(r['bytes'])})"
                elif r["bytes"] > 0:
                    traf_str = format_bytes(r["bytes"])
                else:
                    traf_str = f"{r['conns']} poł."
                _set_menu_item_text(
                    item,
                    f"🟢  {r['server']}  •  {r['program']}  •  {traf_str}  •  {r['proto']} {port_part}",
                )
                item.show()
            else:
                if idx == 0:
                    _set_menu_item_text(item, "⚪  Brak aktywnych połączeń zewnętrznych")
                    item.show()
                else:
                    item.hide()

    return False


def refresh_firewall_report_menu():
    """Asynchronicznie odświeża ostatnie 5 blokad i top 5 połączeń obciążających łącze bez blokowania GTK."""
    global _fw_report_busy
    if _fw_report_busy:
        return
    if not ufw_block_rows and not ufw_ok_rows:
        return
    _fw_report_busy = True
    threading.Thread(target=_collect_firewall_report_worker, daemon=True).start()


def open_blocked_ufw_log(_item=None):
    if not UFW_BLOCK_LOG_VIEW.exists():
        UFW_BLOCK_LOG_VIEW.write_text("Brak zapisanych logów blokad UFW.\n", encoding="utf-8")
    run_command(["xdg-open", str(UFW_BLOCK_LOG_VIEW)], timeout=5)


def open_active_connections_log(_item=None):
    if not UFW_OK_LOG_VIEW.exists():
        UFW_OK_LOG_VIEW.write_text("Brak zapisanych aktywnych połączeń.\n", encoding="utf-8")
    run_command(["xdg-open", str(UFW_OK_LOG_VIEW)], timeout=5)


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


_initial_network_seen = False


def check_new_network_popup():
    global _initial_network_seen
    net_id = get_current_network_id()
    if not net_id:
        state["last_net_id"] = None
        _initial_network_seen = True
        return

    if not _initial_network_seen:
        state["last_net_id"] = net_id
        _initial_network_seen = True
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


def _extract_default_gateway():
    _, out = run_command(["ip", "route"], timeout=5)
    for line in (out or "").splitlines():
        m = re.search(r"\bdefault\s+via\s+([0-9.]+|[0-9a-fA-F:]+)", line)
        if m:
            return m.group(1).strip()
    _, out6 = run_command(["ip", "-6", "route"], timeout=5)
    for line in (out6 or "").splitlines():
        m = re.search(r"\bdefault\s+via\s+([0-9a-fA-F:]+)", line)
        if m:
            return m.group(1).strip()
    return ""


def _collect_auto_network_snapshot():
    snap = {}

    _, svc_nm = run_command(["systemctl", "is-active", "NetworkManager"], timeout=4)
    _, svc_res = run_command(["systemctl", "is-active", "systemd-resolved"], timeout=4)
    snap["nm_active"] = (svc_nm or "").strip()
    snap["resolved_active"] = (svc_res or "").strip()

    _, nm_dev = run_command(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status"], timeout=5)
    snap["nm_device_status"] = (nm_dev or "").strip()

    _, ip_br = run_command(["ip", "-br", "address"], timeout=5)
    snap["ip_br_address"] = (ip_br or "").strip()

    _, rf_out = run_command(["rfkill", "list"], timeout=5)
    snap["rfkill_list"] = (rf_out or "").strip()

    _, route_out = run_command(["ip", "route"], timeout=5)
    snap["ip_route"] = (route_out or "").strip()
    gateway = _extract_default_gateway()
    snap["gateway"] = gateway

    _, active_conns = run_command(["nmcli", "-t", "-f", "TYPE,NAME,DEVICE", "connection", "show", "--active"], timeout=5)
    snap["active_connections"] = (active_conns or "").strip()

    has_connected_dev = False
    has_any_net_dev = False
    for line in (nm_dev or "").splitlines():
        parts = line.split(":")
        if len(parts) < 3:
            continue
        dev_name = parts[0].strip()
        dev_type = parts[1].strip().lower()
        dev_state = parts[2].strip().lower()
        if dev_name == "lo" or dev_type == "loopback":
            continue
        if dev_type in ("wifi", "ethernet", "gsm", "cdma", "tun", "wireguard"):
            has_any_net_dev = True
            if dev_state.startswith("connected") or "connected" in dev_state:
                has_connected_dev = True

    snap["has_any_net_dev"] = has_any_net_dev
    snap["has_connected_dev"] = has_connected_dev
    snap["has_gateway"] = bool(gateway)

    rf_low = (rf_out or "").lower()
    snap["rfkill_soft_blocked"] = "soft blocked: yes" in rf_low
    snap["rfkill_hard_blocked"] = "hard blocked: yes" in rf_low

    if gateway:
        gw_code, gw_out = run_command(["ping", "-c", "2", "-W", "2", gateway], timeout=6)
        snap["gw_ping_ok"] = (gw_code == 0)
        snap["gw_ping_detail"] = gw_out or ("odpowiada" if gw_code == 0 else "brak odpowiedzi")
    else:
        snap["gw_ping_ok"] = False
        snap["gw_ping_detail"] = "brak adresu bramy (default via)"

    inet_code, inet_out = run_command(["ping", "-c", "2", "-W", "2", "1.1.1.1"], timeout=6)
    snap["inet_ping_ok"] = (inet_code == 0)
    snap["inet_ping_detail"] = inet_out or ("odpowiada" if inet_code == 0 else "brak odpowiedzi")

    dns_code, dns_out = run_command(["getent", "hosts", "ubuntu.com"], timeout=6)
    if dns_code != 0:
        res_code, res_out = run_command(["resolvectl", "query", "ubuntu.com"], timeout=6)
        snap["dns_ok"] = (res_code == 0)
        snap["dns_detail"] = res_out or dns_out or "błąd rozwiązywania nazw"
    else:
        snap["dns_ok"] = True
        snap["dns_detail"] = dns_out or "działa"

    return snap


def _build_full_raw_report(snap, answers):
    nl = chr(10)
    lines = [
        "=== PEŁNY RAPORT DIAGNOSTYCZNY SIECI ===",
        f"Data: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "--- Wyniki automatyczne (CLI) ---",
        f"NetworkManager: {snap.get('nm_active') or 'brak'}",
        f"systemd-resolved: {snap.get('resolved_active') or 'brak'}",
        "Aktywne połączenia nmcli:" + nl + (snap.get("active_connections") or "(brak)"),
        "Urządzenia sieciowe (nmcli device status):" + nl + (snap.get("nm_device_status") or "(brak)"),
        "Adresy i interfejsy (ip -br address):" + nl + (snap.get("ip_br_address") or "(brak)"),
        "Blokady rfkill:" + nl + (snap.get("rfkill_list") or "(brak)"),
        "Tablica trasowania (ip route):" + nl + (snap.get("ip_route") or "(brak)"),
        f"Brama domyślna: {snap.get('gateway') or 'brak'}",
        f"Ping do bramy: {'OK' if snap.get('gw_ping_ok') else 'BŁĄD'} ({snap.get('gw_ping_detail')})",
        f"Ping do 1.1.1.1: {'OK' if snap.get('inet_ping_ok') else 'BŁĄD'} ({snap.get('inet_ping_detail')})",
        f"Test DNS (ubuntu.com): {'OK' if snap.get('dns_ok') else 'BŁĄD'} ({snap.get('dns_detail')})",
    ]
    if answers:
        lines.append("")
        lines.append("--- Odpowiedzi i potwierdzenia użytkownika ---")
        for q_label, a_val in answers:
            lines.append(f"• {q_label}: {a_val}")
    return nl.join(lines)


def _compute_diagnosis_summary(snap, answers):
    ans_map = {k: v for k, v in answers}
    findings = []
    recommendations = []

    if snap.get("nm_active") != "active":
        findings.append("Usługa NetworkManager nie jest w stanie active.")
        recommendations.append("Zrestartuj usługę NetworkManager z menu Sieć i transfer.")

    if not snap.get("has_any_net_dev"):
        findings.append("System nie widzi aktywnego interfejsu sieciowego (lub karta jest niedostępna).")
        if snap.get("rfkill_hard_blocked") or snap.get("rfkill_soft_blocked"):
            findings.append("Wykryto blokadę w rfkill (soft/hard block).")
            recommendations.append("Sprawdź przełącznik fizyczny / tryb samolotowy i wykonaj: rfkill unblock wifi.")
        else:
            if ans_map.get("restart_hw") == "Nie":
                findings.append("Problem utrzymuje się bez restartu po zmianach/sterownikach.")
            recommendations.append("Sprawdź blokadę (rfkill list), sterownik (lshw -C network) oraz czy problem występuje po restarcie.")
    elif not snap.get("has_connected_dev"):
        findings.append("Karta sieciowa jest widoczna, ale brak statusu 'connected'.")
        if ans_map.get("physical_ready") == "Nie":
            findings.append("Użytkownik wskazał brak włączonego Wi-Fi / wyłączonego trybu samolotowego / wpiętego kabla.")
            recommendations.append("Włącz Wi-Fi, wyłącz tryb samolotowy lub podepnij kabel i ponów połączenie.")
        else:
            recommendations.append("Kliknij 'Połącz ponownie Wi-Fi' lub 'Restartuj NetworkManager' i sprawdź status połączenia.")
    else:
        findings.append("Wykryto aktywne połączenie sieciowe (ścieżka fizyczna/NM skrócona).")
        if not snap.get("has_gateway"):
            findings.append("Brak domyślnej trasy (default via) do routera/bramy.")
            recommendations.append("Sprawdź dzierżawę DHCP, ustawienia IPv4 lub połącz się ponownie z siecią.")
        elif not snap.get("gw_ping_ok"):
            findings.append(f"Brama ({snap.get('gateway')}) nie odpowiada na ping.")
            if ans_map.get("other_device_ok") == "Nie":
                findings.append("Inne urządzenia również nie mają działającego połączenia/routera.")
                recommendations.append("Sprawdź zasilanie/działanie routera, kabel oraz łączność z routerem.")
            else:
                recommendations.append("Sprawdź łączność z właściwą siecią Wi-Fi/kablem oraz ustawienia routera (uwaga: ICMP może być filtrowane).")
        elif not snap.get("inet_ping_ok"):
            findings.append(f"Brama ({snap.get('gateway')}) odpowiada, ale 1.1.1.1 nie odpowiada.")
            recommendations.append("Problem może dotyczyć routera, zapory/VPN lub dostawcy internetu (sprawdź też otwieranie stron w przeglądarce).")
        elif not snap.get("dns_ok"):
            findings.append("Łączność IP do 1.1.1.1 działa, ale zawodzi rozwiązywanie nazw DNS (ubuntu.com).")
            recommendations.append("Sprawdź 'Profile DNS' (np. Quad9 / Cloudflare) lub ustawienia DNS w IPv4 i status systemd-resolved.")
        else:
            findings.append("Brama, łączność z 1.1.1.1 oraz DNS działają poprawnie.")
            recommendations.append("Jeśli konkretna strona lub usługa nie działa, sprawdź jej status, VPN lub ustawienia przeglądarki/aplikacji.")

    if not findings:
        findings.append("Brak jednoznacznych błędów na podstawowych testach CLI.")

    return findings, recommendations


def network_diagnostics(_item=None):
    GLib.idle_add(_open_network_diagnostics_wizard)
    return True


def _open_network_diagnostics_wizard():
    nl = chr(10)
    snap = _collect_auto_network_snapshot()
    answers = []
    steps = []

    if not snap.get("has_any_net_dev"):
        if snap.get("rfkill_soft_blocked") or snap.get("rfkill_hard_blocked"):
            steps.append({
                "key": "rfkill_check",
                "title": "Krok 1/1 — Blokada karty sieciowej (rfkill)",
                "summary": (
                    "CLI wykryło blokadę w rfkill." + nl
                    + f"Soft block: {'TAK' if snap.get('rfkill_soft_blocked') else 'NIE'} | "
                    f"Hard block: {'TAK' if snap.get('rfkill_hard_blocked') else 'NIE'}"
                ),
                "question": "Czy po wyłączeniu trybu samolotowego / sprawdzeniu przełącznika chcesz przejść do podsumowania i zaleceń?",
                "yes_label": "Tak, pokaż wnioski",
                "no_label": "Nie, pokaż wnioski",
            })
        else:
            steps.append({
                "key": "restart_hw",
                "title": "Krok 1/1 — Karta sieciowa niewidoczna",
                "summary": (
                    "CLI nie widzi aktywnego interfejsu Wi-Fi/Ethernet." + nl
                    + "nmcli device status:" + nl + (snap.get("nm_device_status") or "(brak)")
                ),
                "question": "Czy komputer był już restartowany po wystąpieniu problemu lub zmianie sterownika?",
                "yes_label": "Tak",
                "no_label": "Nie",
            })
    elif not snap.get("has_connected_dev"):
        steps.append({
            "key": "physical_ready",
            "title": "Krok 1/1 — Brak aktywnego połączenia ('connected')",
            "summary": (
                "Karta sieciowa jest widoczna w systemie, ale nie ma aktywnego połączenia." + nl
                + "nmcli device status:" + nl + (snap.get("nm_device_status") or "(brak)")
            ),
            "question": "Czy Wi-Fi jest włączone / tryb samolotowy wyłączony oraz kabel sieciowy (jeśli używasz) wpięty?",
            "yes_label": "Tak",
            "no_label": "Nie",
        })
    else:
        if snap.get("has_gateway") and not snap.get("gw_ping_ok"):
            steps.append({
                "key": "other_device_ok",
                "title": "Krok 1/1 — Brak odpowiedzi od bramy/routera",
                "summary": (
                    f"Połączenie jest aktywne, trasa prowadzi przez bramę {snap.get('gateway')}, "
                    "ale ping do bramy nie odpowiedział."
                ),
                "question": "Czy na innym urządzeniu w tej samej sieci internet lub router działa poprawnie?",
                "yes_label": "Tak",
                "no_label": "Nie",
            })

    dialog = Gtk.Dialog(
        title="Kreator diagnostyki sieci",
        transient_for=None,
        modal=True,
    )
    dialog.add_button("Zamknij", Gtk.ResponseType.CLOSE)
    dialog.set_default_size(640, 440)

    content = dialog.get_content_area()
    content.set_spacing(10)
    content.set_margin_top(12)
    content.set_margin_bottom(12)
    content.set_margin_start(12)
    content.set_margin_end(12)

    lbl_step = Gtk.Label(label="", xalign=0)
    content.pack_start(lbl_step, False, False, 0)

    lbl_info = Gtk.Label(label="", xalign=0)
    lbl_info.set_line_wrap(True)
    lbl_info.set_selectable(True)
    content.pack_start(lbl_info, False, False, 0)

    lbl_question = Gtk.Label(label="", xalign=0)
    lbl_question.set_line_wrap(True)
    content.pack_start(lbl_question, False, False, 0)

    txt_view = Gtk.TextView()
    txt_view.set_editable(False)
    txt_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
    buf = txt_view.get_buffer()

    scroller = Gtk.ScrolledWindow()
    scroller.set_vexpand(True)
    scroller.add(txt_view)
    content.pack_start(scroller, True, True, 0)

    btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    btn_yes = Gtk.Button(label="Tak")
    btn_no = Gtk.Button(label="Nie")
    btn_quick_fix = Gtk.Button(label="Połącz ponownie Wi-Fi")
    btn_copy = Gtk.Button(label="Kopiuj raport")
    btn_box.pack_start(btn_yes, False, False, 0)
    btn_box.pack_start(btn_no, False, False, 0)
    btn_box.pack_start(btn_quick_fix, False, False, 0)
    btn_box.pack_end(btn_copy, False, False, 0)
    content.pack_start(btn_box, False, False, 0)

    step_idx = {"i": 0}

    def render_report():
        lbl_step.set_markup("<b>Raport diagnostyczny — wnioski i zalecenia</b>")
        if snap.get("has_connected_dev") and not steps:
            lbl_info.set_text("Ścieżka skrócona: wykryto aktywne połączenie — pominięto pytania o Wi-Fi i kabel.")
        else:
            lbl_info.set_text("Zebrano wyniki automatyczne CLI oraz odpowiedzi z kreatora.")
        lbl_question.set_text("")
        btn_yes.hide()
        btn_no.hide()
        btn_quick_fix.hide()
        btn_copy.show()

        findings, recs = _compute_diagnosis_summary(snap, answers)
        report_parts = [
            "WNIOSKI:",
            *[f"• {f}" for f in findings],
            "",
            "CO ZROBIĆ DALEJ:",
            *[f"• {r}" for r in recs],
            "",
            _build_full_raw_report(snap, answers),
        ]
        buf.set_text(nl.join(report_parts))

    def render_step():
        idx = step_idx["i"]
        if idx >= len(steps):
            render_report()
            return
        st = steps[idx]
        lbl_step.set_markup(f"<b>{st['title']}</b>")
        lbl_info.set_text(st["summary"])
        lbl_question.set_markup(f"<b>Pytanie:</b> {st['question']}")
        btn_yes.set_label(st["yes_label"])
        btn_no.set_label(st["no_label"])
        btn_yes.show()
        btn_no.show()
        btn_copy.hide()
        if st["key"] == "physical_ready":
            btn_quick_fix.show()
        else:
            btn_quick_fix.hide()
        buf.set_text(
            "Bieżący stan interfejsów i tras:" + nl
            + f"• Brama domyślna: {snap.get('gateway') or 'brak'}" + nl
            + f"• Ping brama: {'OK' if snap.get('gw_ping_ok') else 'brak'}" + nl
            + f"• Ping 1.1.1.1: {'OK' if snap.get('inet_ping_ok') else 'brak'}" + nl
            + f"• DNS (ubuntu.com): {'OK' if snap.get('dns_ok') else 'brak'}"
        )

    def on_answer(val):
        idx = step_idx["i"]
        if idx < len(steps):
            answers.append((steps[idx]["key"], val))
        step_idx["i"] += 1
        render_step()

    def on_quick_wifi(_b):
        reconnect_wifi(None)
        refreshed = _collect_auto_network_snapshot()
        snap.update(refreshed)
        if snap.get("has_connected_dev"):
            answers.append(("physical_ready", "Połączono ponownie po akcji Wi-Fi"))
            step_idx["i"] = len(steps)
            render_step()
        else:
            lbl_info.set_text(
                "Ponowne połączenie Wi-Fi nie przyniosło jeszcze statusu 'connected'." + nl
                + "nmcli device status:" + nl + (snap.get("nm_device_status") or "(brak)")
            )

    def on_copy_report(_b):
        start_it, end_it = buf.get_bounds()
        full_txt = buf.get_text(start_it, end_it, True)
        for sel in (Gdk.SELECTION_CLIPBOARD, Gdk.SELECTION_PRIMARY):
            cb = Gtk.Clipboard.get(sel)
            if cb:
                cb.set_text(full_txt, -1)

    btn_yes.connect("clicked", lambda _b: on_answer("Tak"))
    btn_no.connect("clicked", lambda _b: on_answer("Nie"))
    btn_quick_fix.connect("clicked", on_quick_wifi)
    btn_copy.connect("clicked", on_copy_report)

    dialog.show_all()
    if not steps:
        render_report()
    else:
        render_step()
    dialog.run()
    dialog.destroy()
    return False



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

    scan_item = Gtk.MenuItem(label="🧹  Skanuj czyszczenie (podgląd)")
    scan_item.connect("activate", scan_cleanup_dialog)
    disk_menu.append(scan_item)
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
    """Wstawia sekcję ostatnich 5 blokad + link do logu oraz top 5 połączeń obciążających łącze + link."""
    target_menu.append(Gtk.SeparatorMenuItem())

    b_summary_item = Gtk.MenuItem(label="⚪  Ostatnie 5 blokad: zbieranie danych…")
    b_summary_item.set_sensitive(False)
    target_menu.append(b_summary_item)
    ufw_block_summary_items.append(b_summary_item)

    b_group = []
    for _ in range(MAX_FW_BLOCK_ROWS):
        r_item = Gtk.MenuItem(label="⚪  …")
        target_menu.append(r_item)
        b_group.append(r_item)
    ufw_block_rows.append(b_group)

    link_block_item = Gtk.MenuItem(label="📄  Otwórz pełny log zablokowanych…")
    link_block_item.connect("activate", open_blocked_ufw_log)
    target_menu.append(link_block_item)

    target_menu.append(Gtk.SeparatorMenuItem())

    o_summary_item = Gtk.MenuItem(label="⚪  Top 5 połączeń (obciążenie łącza): zbieranie danych…")
    o_summary_item.set_sensitive(False)
    target_menu.append(o_summary_item)
    ufw_ok_summary_items.append(o_summary_item)

    o_group = []
    for _ in range(MAX_FW_OK_ROWS):
        r_item = Gtk.MenuItem(label="⚪  …")
        target_menu.append(r_item)
        o_group.append(r_item)
    ufw_ok_rows.append(o_group)

    link_ok_item = Gtk.MenuItem(label="📄  Otwórz listę wszystkich aktywnych połączeń…")
    link_ok_item.connect("activate", open_active_connections_log)
    target_menu.append(link_ok_item)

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


DNS_PROFILES = {
    "Quad9": {
        "label": "Quad9 (filtr zagrożeń)",
        "servers": ["9.9.9.9", "149.112.112.112"],
        "revert": False,
    },
    "Cloudflare": {
        "label": "Cloudflare (szybki)",
        "servers": ["1.1.1.1", "1.0.0.1"],
        "revert": False,
    },
    "VPN": {
        "label": "VPN (domyślny tunelu/systemu)",
        "servers": [],
        "revert": True,
    },
}

dns_status_item = None
dns_menu_trigger_item = None
dns_radio_items = {}


def _get_dns_target_interfaces():
    targets = []
    try:
        out = Path("/proc/net/dev").read_text(encoding="utf-8", errors="replace")
        ifaces = []
        for line in out.splitlines()[2:]:
            if ":" in line:
                name = line.split(":", 1)[0].strip()
                if name and name != "lo":
                    ifaces.append(name)
        for prefix in ("proton", "wg", "tun", "ppp"):
            for iface in ifaces:
                if iface.startswith(prefix) and iface not in targets:
                    targets.append(iface)
        for prefix in ("wl", "en", "eth"):
            for iface in ifaces:
                if iface.startswith(prefix) and iface not in targets:
                    targets.append(iface)
    except OSError:
        pass
    if not targets:
        targets = ["proton0", "wlo1"]
    return targets


_dns_sync_busy = False


def _detect_current_dns_profile_from_system():
    _, out = run_command(["resolvectl", "status"], timeout=5)
    if not out:
        return state.get("dns_profile") or "VPN"
    for pname, pdef in DNS_PROFILES.items():
        if pname == "VPN" or pdef.get("revert"):
            continue
        srvs = pdef.get("servers") or []
        if srvs and any(s in out for s in srvs):
            return pname
    if "9.9.9.9" in out or "149.112.112.112" in out:
        return "Quad9" if "Quad9" in DNS_PROFILES else (state.get("dns_profile") or "VPN")
    if "1.1.1.1" in out or "1.0.0.1" in out:
        return "Cloudflare" if "Cloudflare" in DNS_PROFILES else (state.get("dns_profile") or "VPN")
    return state.get("dns_profile") if state.get("dns_profile") in DNS_PROFILES else "VPN"


def _apply_dns_ui_state(profile_name):
    if profile_name not in DNS_PROFILES:
        profile_name = "VPN"
    state["dns_profile"] = profile_name
    pdef = DNS_PROFILES[profile_name]
    if dns_menu_trigger_item:
        dns_menu_trigger_item.set_label(f"🌐  Profil DNS: {profile_name}")
    if dns_status_item:
        if pdef.get("revert"):
            dns_status_item.set_label(f"🌐  Profil DNS: {profile_name} (auto/tunel)")
        else:
            dns_status_item.set_label(f"🌐  Profil DNS: {profile_name} ({', '.join(pdef['servers'])})")
    for pname, r_item in dns_radio_items.items():
        should_active = (pname == profile_name)
        if r_item.get_active() != should_active:
            r_item.set_active(should_active)


def _dns_check_worker():
    global _dns_sync_busy
    try:
        detected = _detect_current_dns_profile_from_system()
        GLib.idle_add(_apply_dns_ui_state, detected)
    finally:
        _dns_sync_busy = False


def refresh_dns_menu(_item=None):
    """Nie wywołuje pkexec; przy ręcznym odświeżeniu sprawdza resolvectl w tle."""
    global _dns_sync_busy
    current = state.get("dns_profile") or "VPN"
    _apply_dns_ui_state(current)
    if _item is not None and not _dns_sync_busy:
        _dns_sync_busy = True
        threading.Thread(target=_dns_check_worker, daemon=True).start()


def _apply_dns_worker(profile_name, cmds):
    global _dns_sync_busy
    try:
        pkexec = shutil.which("pkexec")
        code, output = run_command([pkexec, "sh", "-c", " && ".join(cmds)], timeout=25)
        if code == 0:
            state["dns_profile"] = profile_name
            save_config()
            GLib.idle_add(_apply_dns_ui_state, profile_name)
        else:
            prev = state.get("dns_profile") or "VPN"
            GLib.idle_add(_apply_dns_ui_state, prev)
            GLib.idle_add(
                show_message,
                "Profile DNS",
                output or "Nie udało się zmienić profilu DNS albo operację anulowano.",
                Gtk.MessageType.WARNING,
            )
    finally:
        _dns_sync_busy = False


def apply_dns_profile(profile_name, _item=None):
    global _dns_sync_busy
    if profile_name not in DNS_PROFILES:
        return
    if _item is not None and hasattr(_item, "get_active") and not _item.get_active():
        return
    if profile_name == state.get("dns_profile"):
        return
    if _dns_sync_busy:
        return

    resolvectl = shutil.which("resolvectl")
    pkexec = shutil.which("pkexec")
    if not pkexec or not resolvectl:
        show_message("Profile DNS", "Nie znaleziono pkexec lub resolvectl.", Gtk.MessageType.WARNING)
        return

    pdef = DNS_PROFILES[profile_name]
    targets = _get_dns_target_interfaces()
    cmds = []
    if pdef.get("revert"):
        for iface in targets:
            cmds.append(f"{resolvectl} revert {iface} || true")
    else:
        srv_str = " ".join(pdef["servers"])
        for iface in targets:
            cmds.append(f"{resolvectl} dns {iface} {srv_str} || true")

    _dns_sync_busy = True
    threading.Thread(target=_apply_dns_worker, args=(profile_name, cmds), daemon=True).start()


DNS_PRESET_CATALOG = [
    {
        "name": "Public Wi-Fi (Cloudflare Malware)",
        "label": "Public Wi-Fi — Cloudflare Malware (1.1.1.2, 1.0.0.2)",
        "servers": ["1.1.1.2", "1.0.0.2"],
        "desc": "Blokuje znane złośliwe oprogramowanie i phishing na otwartym Wi-Fi.",
    },
    {
        "name": "Public Wi-Fi (Cloudflare Family)",
        "label": "Public Wi-Fi — Cloudflare Family (1.1.1.3, 1.0.0.3)",
        "servers": ["1.1.1.3", "1.0.0.3"],
        "desc": "Dodatkowa ochrona przed malware oraz filtrowanie treści dla dorosłych.",
    },
    {
        "name": "Public Wi-Fi (AdGuard Protection)",
        "label": "Public Wi-Fi — AdGuard DNS (94.140.14.14, 94.140.15.15)",
        "servers": ["94.140.14.14", "94.140.15.15"],
        "desc": "Blokowanie reklam, trackerów, phishingu i niebezpiecznych domen.",
    },
    {
        "name": "Quad9 Secured",
        "label": "Quad9 Secured (9.9.9.9, 149.112.112.112)",
        "servers": ["9.9.9.9", "149.112.112.112"],
        "desc": "Filtrowanie zagrożeń z naciskiem na prywatność.",
    },
    {
        "name": "Mullvad Adblock DNS",
        "label": "Mullvad Adblock (194.242.2.2, 194.242.2.3)",
        "servers": ["194.242.2.2", "194.242.2.3"],
        "desc": "Prywatny resolver blokujący reklamy i moduły śledzące.",
    },
]

dns_submenu_container = None


def _parse_dns_servers_input(raw_text):
    tokens = re.split(r"[\s,;]+", (raw_text or "").strip())
    servers = []
    for tok in tokens:
        t = tok.strip()
        if not t:
            continue
        ipaddress.ip_address(t)
        if t not in servers:
            servers.append(t)
    return servers


def _populate_dns_submenu(sub):
    global dns_status_item, dns_radio_items
    dns_radio_items = {}
    for child in list(sub.get_children()):
        sub.remove(child)

    dns_status_item = Gtk.MenuItem(label="🌐  Profil DNS: sprawdzanie…")
    dns_status_item.set_sensitive(False)
    sub.append(dns_status_item)

    btn_manage = Gtk.MenuItem(label="➕  Dodaj / zarządzaj profilami DNS…")
    btn_manage.connect("activate", open_dns_profiles_dialog)
    sub.append(btn_manage)

    btn_ref = Gtk.MenuItem(label="🔄  Odśwież status DNS")
    btn_ref.connect("activate", refresh_dns_menu)
    sub.append(btn_ref)

    sub.append(Gtk.SeparatorMenuItem())

    group = None
    ordered_names = [k for k in DNS_PROFILES.keys() if k != "VPN"] + (["VPN"] if "VPN" in DNS_PROFILES else [])
    for pname in ordered_names:
        pdef = DNS_PROFILES[pname]
        item_title = pdef.get("label") or pname
        if pdef.get("servers") and str(pname) not in item_title:
            item_title = f"{item_title} ({', '.join(pdef['servers'])})"
        r_item = Gtk.RadioMenuItem.new_with_label(group, item_title)
        if group is None:
            group = r_item.get_group()
        r_item.set_active(state.get("dns_profile") == pname)
        r_item.connect("activate", lambda w, p=pname: apply_dns_profile(p, w))
        dns_radio_items[pname] = r_item
        sub.append(r_item)

    refresh_dns_menu()
    sub.show_all()


def rebuild_dns_submenu():
    if dns_submenu_container is not None:
        _populate_dns_submenu(dns_submenu_container)


def open_dns_profiles_dialog(_item=None):
    GLib.idle_add(_open_dns_profiles_dialog_impl)
    return True


def _open_dns_profiles_dialog_impl():
    dialog = Gtk.Dialog(
        title="Profile DNS — własne profile i katalog",
        transient_for=None,
        modal=False,
    )
    dialog.set_keep_above(True)
    dialog.add_button("Zamknij", Gtk.ResponseType.CLOSE)
    dialog.set_default_size(640, 440)

    content = dialog.get_content_area()
    content.set_spacing(8)
    content.set_margin_top(10)
    content.set_margin_bottom(10)
    content.set_margin_start(10)
    content.set_margin_end(10)

    lbl_active = Gtk.Label(label="Zapisane profile DNS:", xalign=0)
    content.pack_start(lbl_active, False, False, 0)

    store = Gtk.ListStore(str, str, str)
    tree = Gtk.TreeView(model=store)
    tree.append_column(Gtk.TreeViewColumn("Profil", Gtk.CellRendererText(), text=0))
    col_srv = Gtk.TreeViewColumn("Serwery DNS", Gtk.CellRendererText(), text=1)
    col_srv.set_expand(True)
    tree.append_column(col_srv)
    tree.append_column(Gtk.TreeViewColumn("Typ", Gtk.CellRendererText(), text=2))

    scroller = Gtk.ScrolledWindow()
    scroller.set_min_content_height(130)
    scroller.add(tree)
    content.pack_start(scroller, True, True, 0)

    btn_del = Gtk.Button(label="Usuń zaznaczony własny profil")
    content.pack_start(btn_del, False, False, 0)

    content.pack_start(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL), False, False, 0)
    content.pack_start(Gtk.Label(label="Dodaj nowy profil DNS (np. pod Public Wi-Fi):", xalign=0), False, False, 0)

    grid = Gtk.Grid(column_spacing=8, row_spacing=6)
    ent_name = Gtk.Entry(placeholder_text="np. Public Wi-Fi Super Secure")
    ent_servers = Gtk.Entry(placeholder_text="np. 9.9.9.9, 94.140.14.14")
    btn_add = Gtk.Button(label="+ Dodaj profil")

    grid.attach(Gtk.Label(label="Nazwa profilu:", xalign=0), 0, 0, 1, 1)
    grid.attach(ent_name, 1, 0, 1, 1)
    grid.attach(Gtk.Label(label="Adresy IP DNS:", xalign=0), 0, 1, 1, 1)
    grid.attach(ent_servers, 1, 1, 1, 1)
    grid.attach(btn_add, 1, 2, 1, 1)
    ent_name.set_hexpand(True)
    ent_servers.set_hexpand(True)
    content.pack_start(grid, False, False, 0)

    content.pack_start(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL), False, False, 0)
    content.pack_start(Gtk.Label(label="Pobierz / dodaj gotowy profil z katalogu:", xalign=0), False, False, 0)

    cat_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    cmb_preset = Gtk.ComboBoxText()
    for preset in DNS_PRESET_CATALOG:
        cmb_preset.append_text(preset["label"])
    cmb_preset.set_active(0)
    btn_import_preset = Gtk.Button(label="Dodaj do moich profili")
    cat_box.pack_start(cmb_preset, True, True, 0)
    cat_box.pack_start(btn_import_preset, False, False, 0)
    content.pack_start(cat_box, False, False, 0)

    lbl_preset_desc = Gtk.Label(label=DNS_PRESET_CATALOG[0]["desc"], xalign=0)
    lbl_preset_desc.set_line_wrap(True)
    content.pack_start(lbl_preset_desc, False, False, 0)

    def reload_store():
        store.clear()
        for k, v in DNS_PROFILES.items():
            srvs_txt = "auto / tunel (revert)" if v.get("revert") else ", ".join(v.get("servers") or [])
            typ_txt = "własny" if v.get("custom") else "wbudowany"
            store.append([k, srvs_txt, typ_txt])

    def on_preset_changed(_c):
        idx = cmb_preset.get_active()
        if 0 <= idx < len(DNS_PRESET_CATALOG):
            lbl_preset_desc.set_text(DNS_PRESET_CATALOG[idx]["desc"])

    def on_add_custom(_b):
        pname = ent_name.get_text().strip()
        raw_s = ent_servers.get_text().strip()
        if not pname:
            show_message("Profile DNS", "Podaj nazwę profilu DNS.", Gtk.MessageType.WARNING)
            return
        if pname in DNS_PROFILES and not DNS_PROFILES[pname].get("custom"):
            show_message("Profile DNS", "Nie można nadpisać wbudowanego profilu.", Gtk.MessageType.WARNING)
            return
        try:
            servers = _parse_dns_servers_input(raw_s)
        except ValueError as err:
            show_message("Profile DNS", f"Niepoprawny adres IP DNS:\n{err}", Gtk.MessageType.WARNING)
            return
        if not servers:
            show_message("Profile DNS", "Podaj przynajmniej jeden poprawny adres IP DNS.", Gtk.MessageType.WARNING)
            return

        DNS_PROFILES[pname] = {
            "label": f"{pname} ({', '.join(servers)})",
            "servers": servers,
            "revert": False,
            "custom": True,
        }
        save_config()
        rebuild_dns_submenu()
        reload_store()
        ent_name.set_text("")
        ent_servers.set_text("")

    def on_import_preset(_b):
        idx = cmb_preset.get_active()
        if not (0 <= idx < len(DNS_PRESET_CATALOG)):
            return
        preset = DNS_PRESET_CATALOG[idx]
        pname = preset["name"]
        DNS_PROFILES[pname] = {
            "label": preset["label"],
            "servers": list(preset["servers"]),
            "revert": False,
            "custom": True,
        }
        save_config()
        rebuild_dns_submenu()
        reload_store()
        show_message("Profile DNS", f"Dodano profil '{pname}' do menu Profile DNS.")

    def on_delete_custom(_b):
        model, it = tree.get_selection().get_selected()
        if not it:
            show_message("Profile DNS", "Zaznacz profil na liście.", Gtk.MessageType.INFO)
            return
        pname, _, typ_txt = model[it]
        if typ_txt != "własny":
            show_message("Profile DNS", "Można usuwać tylko własne lub dodane z katalogu profile.", Gtk.MessageType.WARNING)
            return
        DNS_PROFILES.pop(pname, None)
        if state.get("dns_profile") == pname:
            state["dns_profile"] = "VPN"
        save_config()
        rebuild_dns_submenu()
        reload_store()

    cmb_preset.connect("changed", on_preset_changed)
    btn_add.connect("clicked", on_add_custom)
    btn_import_preset.connect("clicked", on_import_preset)
    btn_del.connect("clicked", on_delete_custom)

    reload_store()
    dialog.show_all()
    dialog.present()
    dialog.run()
    dialog.destroy()
    return False


def build_dns_submenu():
    global dns_submenu_container
    dns_submenu_container = Gtk.Menu()
    _populate_dns_submenu(dns_submenu_container)
    return dns_submenu_container


def build_menu():
    global status_item, memory_summary_item, swap_rows, disk_menu, services_menu, autostart_menu
    global net_session_item, net_day_item, net_month_item, net_quota_summary_item

    menu = Gtk.Menu()

    # 1. Stan i szybka akcja główna
    status_item = Gtk.MenuItem(label="Kraj/IP: sprawdzanie…")
    menu.append(status_item)

    item_check = Gtk.MenuItem(label="Sprawdź teraz")
    item_check.connect("activate", start_check)
    menu.append(item_check)

    # 2. Sieć i transfer (od podsumowania i akcji do konfiguracji i szczegółów)
    network_item = Gtk.MenuItem(label="Sieć i transfer")
    network_menu = Gtk.Menu()

    net_session_item = Gtk.MenuItem(label="📶  Sesja: ↓ 0 B  ↑ 0 B")
    network_menu.append(net_session_item)

    net_day_item = Gtk.MenuItem(label="🟢  Dziś: 0 B")
    network_menu.append(net_day_item)

    net_month_item = Gtk.MenuItem(label="🟢  Miesiąc: 0 B")
    network_menu.append(net_month_item)

    net_quota_summary_item = Gtk.MenuItem(label="🟢  Quota: 3.0 GB/dzień | alarm 80%")
    network_menu.append(net_quota_summary_item)

    item_reset_day = Gtk.MenuItem(label="🔄  Resetuj licznik dzienny")
    item_reset_day.connect("activate", reset_daily_net_usage)
    network_menu.append(item_reset_day)

    item_reset_month = Gtk.MenuItem(label="🔄  Resetuj licznik miesięczny")
    item_reset_month.connect("activate", reset_monthly_net_usage)
    network_menu.append(item_reset_month)

    item_quota_cfg = Gtk.MenuItem(label="⚙️  Ustaw quotę i alarm…")
    item_quota_cfg.connect("activate", open_network_quota_dialog)
    network_menu.append(item_quota_cfg)

    network_menu.append(Gtk.SeparatorMenuItem())

    item_diag = Gtk.MenuItem(label="🩺  Kreator diagnostyki sieci…")
    item_diag.connect("activate", network_diagnostics)
    network_menu.append(item_diag)

    item_wifi = Gtk.MenuItem(label="📡  Połącz ponownie Wi-Fi")
    item_wifi.connect("activate", reconnect_wifi)
    network_menu.append(item_wifi)

    global dns_menu_trigger_item
    cur_dns_p = state.get("dns_profile") or "VPN"
    dns_menu_trigger_item = Gtk.MenuItem(label=f"🌐  Profil DNS: {cur_dns_p}")
    dns_menu_trigger_item.set_submenu(build_dns_submenu())
    network_menu.append(dns_menu_trigger_item)

    item_open_net_log = Gtk.MenuItem(label="📄  Log transferu (MB)")
    item_open_net_log.connect("activate", open_network_log)
    network_menu.append(item_open_net_log)

    item_dns = Gtk.MenuItem(label="🔁  Restartuj DNS")
    item_dns.connect(
        "activate",
        lambda _item: restart_service("systemd-resolved"),
    )
    network_menu.append(item_dns)

    item_nm = Gtk.MenuItem(label="🔁  Restartuj NetworkManager")
    item_nm.connect(
        "activate",
        lambda _item: restart_service("NetworkManager"),
    )
    network_menu.append(item_nm)

    firewall_item = Gtk.MenuItem(label="🛡️  Firewall")
    firewall_item.set_submenu(build_firewall_menu())
    network_menu.append(firewall_item)

    network_item.set_submenu(network_menu)
    menu.append(network_item)

    # 3. Wydajność (CPU / RAM / Swap)
    resource_item = Gtk.MenuItem(label="Wydajność (CPU / RAM / Swap)")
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

    # 4. Dyski i czyszczenie
    disk_item = Gtk.MenuItem(label="Dyski i czyszczenie")
    disk_menu = Gtk.Menu()
    disk_item.set_submenu(disk_menu)
    menu.append(disk_item)

    # 5. Usługi systemowe
    services_item = Gtk.MenuItem(label="Usługi systemowe")
    services_menu = Gtk.Menu()
    services_item.set_submenu(services_menu)
    menu.append(services_item)

    # 6. Autostart i kopie
    autostart_item = Gtk.MenuItem(label="Autostart i kopie")
    autostart_menu = Gtk.Menu()
    autostart_item.set_submenu(autostart_menu)
    menu.append(autostart_item)

    # 7. Wyjście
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
