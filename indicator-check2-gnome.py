#!/usr/bin/env python3

import gi
gi.require_version("Gtk", "3.0")
gi.require_version("AyatanaAppIndicator3", "0.1")

from gi.repository import Gtk, AyatanaAppIndicator3, GLib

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

import psutil


APP_ID = "vpn-country-indicator"
CHECK_INTERVAL_SECONDS = 60

CACHE_DIR = Path.home() / ".cache" / APP_ID
FLAG_DIR = CACHE_DIR / "flags"
FLAG_DIR.mkdir(parents=True, exist_ok=True)

state = {
    "ip": None,
    "country": None,
    "code": None,
    "icon": None,
    "busy": False,
}

indicator = None
status_item = None
resource_rows = {}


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
    """Zwraca kolorową kropkę co 25%."""
    if value < 25.0:
        return "🟢"
    if value < 50.0:
        return "🔵"
    if value < 75.0:
        return "🟡"
    if value < 100.0:
        return "🟠"
    return "🔴"


def get_flag_path(code):
    """Pobiera flagę SVG i zapisuje ją lokalnie w cache."""
    if not re.fullmatch(r"[A-Z]{2}", code or ""):
        return make_placeholder()

    path = FLAG_DIR / f"{code.lower()}.svg"

    if path.exists():
        return path

    data = fetch_bytes(f"https://flagcdn.com/{code.lower()}.svg")

    if b"<svg" not in data[:2000]:
        raise ValueError("Serwer nie zwrócił pliku SVG.")

    temporary = path.with_suffix(".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)

    return path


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
        status_item.set_label(f"{state['country']} | IP: {state['ip']}")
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

            # Ostatnie pole z aktywnego połączenia to zwykle nazwa urządzenia,
            # np. proton0.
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


def send_process_signal(pid, name, action_label, sig):
    if not pid:
        return

    try:
        proc = psutil.Process(pid)
        proc.send_signal(sig)
        GLib.idle_add(refresh_resource_monitor)
    except psutil.NoSuchProcess:
        show_message(
            "Proces",
            f"Proces {name} (PID {pid}) już nie istnieje.",
            Gtk.MessageType.INFO,
        )
    except psutil.AccessDenied:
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

    indicator.set_icon_full(
        str(state["icon"]),
        f"{state['country']} — publiczny adres IP {state['ip']}",
    )
    update_status()

    return False


def check_worker():
    """Sprawdza IP w tle; geolokalizację wykonuje tylko po zmianie IP."""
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

            flag_path = get_flag_path(code)

            result = {
                "kind": "changed",
                "ip": ip_text,
                "country": country_label(code, data.get("country_name")),
                "code": code,
                "icon": flag_path,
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

    cpu_total = psutil.cpu_percent(interval=None)
    memory = psutil.virtual_memory()
    total_ram_bytes = memory.total or 1

    # Krótki wskaźnik na górnym pasku
    indicator.set_label(
        f"CPU {cpu_total:.0f}%  RAM {memory.percent:.0f}%",
        "CPU 100%  RAM 100%",
    )

    processes = []
    for proc in psutil.process_iter(["pid", "name", "memory_info"]):
        try:
            info = proc.info
            rss_bytes = info["memory_info"].rss
            processes.append({
                "pid": info["pid"],
                "name": info["name"] or "nieznany",
                "cpu": proc.cpu_percent(interval=None),
                "ram_mb": rss_bytes / (1024 * 1024),
                "ram_pct": (rss_bytes / total_ram_bytes) * 100.0,
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, TypeError):
            continue

    by_cpu = sorted(processes, key=lambda p: p["cpu"], reverse=True)[:5]
    by_ram = sorted(processes, key=lambda p: p["ram_mb"], reverse=True)[:5]

    for index, proc in enumerate(by_cpu):
        entry = resource_rows.get(f"cpu_{index}")
        if not entry:
            continue
        entry["pid"] = proc["pid"]
        entry["name"] = proc["name"]
        dot = get_tier_dot(proc["cpu"])
        entry["item"].set_label(
            f'{dot}  {proc["cpu"]:5.1f}%  {proc["name"]} (PID {proc["pid"]})'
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


def build_menu():
    global status_item

    menu = Gtk.Menu()

    status_item = Gtk.MenuItem(label="Kraj/IP: sprawdzanie…")
    status_item.set_sensitive(False)
    menu.append(status_item)

    item_check = Gtk.MenuItem(label="Sprawdź teraz")
    item_check.connect("activate", start_check)
    menu.append(item_check)

    network_item = Gtk.MenuItem(label="Sieć")
    network_menu = Gtk.Menu()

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

    network_item.set_submenu(network_menu)
    menu.append(network_item)

    resource_item = Gtk.MenuItem(label="Monitor CPU / RAM")
    resource_menu = Gtk.Menu()

    cpu_heading = Gtk.MenuItem(label="Największe użycie CPU")
    cpu_heading.set_sensitive(False)
    resource_menu.append(cpu_heading)

    for index in range(5):
        resource_menu.append(build_process_row(f"cpu_{index}"))

    ram_heading = Gtk.MenuItem(label="Największe użycie RAM")
    ram_heading.set_sensitive(False)
    resource_menu.append(ram_heading)

    for index in range(5):
        resource_menu.append(build_process_row(f"ram_{index}"))

    resource_item.set_submenu(resource_menu)
    menu.append(resource_item)

    item_quit = Gtk.MenuItem(label="Wyjście")
    item_quit.connect("activate", Gtk.main_quit)
    menu.append(item_quit)

    menu.show_all()
    return menu


def main():
    global indicator

    placeholder = make_placeholder()

    indicator = AyatanaAppIndicator3.Indicator.new(
        APP_ID,
        str(placeholder),
        AyatanaAppIndicator3.IndicatorCategory.SYSTEM_SERVICES,
    )
    indicator.set_status(AyatanaAppIndicator3.IndicatorStatus.ACTIVE)
    indicator.set_menu(build_menu())

    start_check()
    GLib.timeout_add_seconds(CHECK_INTERVAL_SECONDS, periodic_check)

    # Pierwszy pomiar CPU służy jako punkt odniesienia
    for proc in psutil.process_iter():
        try:
            proc.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    GLib.timeout_add_seconds(2, refresh_resource_monitor)

    Gtk.main()


if __name__ == "__main__":
    main()