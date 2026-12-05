# Indicator Network Check & System Monitor (GNOME)

[![Linux](https://img.shields.io/badge/Platform-Linux%20(GNOME%20%2F%20Ubuntu)-FCC624?logo=linux&logoColor=black)](https://ubuntu.com/)
[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![GTK3](https://img.shields.io/badge/UI-GTK%203%20%2F%20AyatanaAppIndicator3-4A86CF?logo=gnome&logoColor=white)](https://www.gtk.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Rozbudowany aplet zasobnika systemowego (AppIndicator) dla środowisk **GNOME / Ubuntu**, łączący monitoring połączenia sieciowego i VPN (flaga kraju wyjściowego + publiczne IP), zarządzanie zaporą **UFW**, przełączanie profili **DNS**, kontrolę limitów transferu danych (Quota), kreator diagnostyki sieci oraz lekki monitor zasobów systemowych (`CPU`, `RAM`, `Swap`, dyski, usługi `systemd` i autostart).

## Spis treści

* [Główne funkcje](#-główne-funkcje)
* [Architektura i struktura menu](#-architektura-i-struktura-menu)
* [Wymagania systemowe](#-wymagania-systemowe)
* [Instalacja i uruchomienie](#-instalacja-i-uruchomienie)
* [Konfiguracja i pliki danych](#-konfiguracja-i-pliki-danych)
* [Zastosowane technologie i bezpieczeństwo](#-zastosowane-technologie-i-bezpieczeństwo)
* [Licencja](#-licencja)

## Główne funkcje

### 1. Monitoring VPN, publicznego IP i kraju

* Automatyczne sprawdzanie publicznego adresu IP (`api64.ipify.org`) oraz geolokalizacji (`ipapi.co`).
* Dynamiczna aktualizacja ikony w górnym pasku GNOME na **flagę kraju wyjściowego** (pobieraną z `flagcdn.com` i zapisywaną lokalnie w pamięci podręcznej).
* Wyświetlanie na bieżąco obciążenia `CPU` oraz `RAM` wraz ze wskaźnikiem statusu limitu danych (`🟢` / `🟠` / `🔴`) bezpośrednio na pasku.

### 2. Sieć, transfer danych (Quota) i DNS

* **Licznik transferu danych** (odczyt bezpośredni z `/proc/net/dev` z zachowaniem ciągłości po restarcie komputera dzięki identyfikacji `boot_id`):
  * Statystyki dla bieżącej sesji, dnia oraz miesiąca (`↓ RX` / `↑ TX`).
  * Konfigurowalne limity (Quota dzienna i miesięczna w GB) oraz próg alarmowy (domyślnie `80%`) z powiadomieniami wizualnymi (`🟢` / `🟡` / `🟠` / `🔴`) i oknem ostrzegawczym.
  * Eksport historii użycia do pliku dziennika `net_usage.log`.
* **Profile DNS (`systemd-resolved` / `resolvectl`)**:
  * Szybkie przełączanie między profilami (**Quad9**, **Cloudflare**, **VPN / domyślny tunelu**).
  * Menedżer własnych profili DNS oraz wbudowany katalog gotowych konfiguracji (np. *Cloudflare Malware/Family*, *AdGuard DNS*, *Mullvad Adblock*).
* **Kreator diagnostyki sieci**:
  * Automatyczna analiza warstwy sprzętowej i sieciowej (`nmcli`, `ip route`, `ip -br address`, `rfkill`, `ping`, `getent`, `resolvectl`).
  * Inteligentne skracanie ścieżki pytań (pomija pytania fizyczne, gdy interfejs i brama są aktywne) oraz generowanie pełnego raportu gotowego do skopiowania.
* Szybkie akcje naprawcze: ponowne połączenie Wi-Fi (`nmcli`), restart `systemd-resolved` oraz restart `NetworkManager`.

### 3. Zapora sieciowa UFW (dedykowany drugi indykator + podmenu)

* Osobna ikona statusu UFW na pasku z podglądem aktywnego profilu (`🟢 Dom`, `🔵 Biuro`, `🔴 Publiczny`).
* **Automatyczne wykrywanie nowych sieci Wi-Fi/LAN** — okno wyboru i zapamiętania profilu zapory przed zestawieniem połączenia VPN.
* **Raport na żywo w menu**:
  * Ostatnie 5 zablokowanych połączeń (`UFW BLOCK` z logów systemowych / `journalctl`) z rozwiązywaniem nazw hostów (PTR) i pełnym logiem.
  * Top 5 aktywnych połączeń zewnętrznych (`ss -tunap -i`) posortowanych według bieżącego obciążenia łącza (`B/s`).
* Graficzny menedżer reguł i profili UFW (dodawanie/usuwanie reguł, edycja polityk `incoming`/`outgoing`, aplikowanie na żywo bez restartu demona).

### 4. Monitor zasobów, dysków, usług i autostartu

* **Wydajność (`CPU / RAM / Swap`)**:
  * Pomiar obciążenia w oparciu o `/proc/stat`, `/proc/meminfo` oraz `/proc/[pid]/stat` (bez zewnętrznych zależności typu `psutil`).
  * Lista **Top 5 procesów** dla CPU i RAM z możliwością wysłania sygnałów (`SIGSTOP`, `SIGCONT`, `SIGTERM`, `SIGKILL`).
  * Podgląd zużycia Swap per proces oraz funkcja bezpiecznego zwalniania pamięci Swap (`swapoff -a && swapon -a`).
* **Dyski i czyszczenie**:
  * Podgląd zajętości zamontowanych partycji (`/proc/mounts`).
  * Skaner miejsca do odzyskania (tryb podglądu *read-only* dla pamięci podręcznej APT, przeglądarek, logów, raportów awarii i Kosza).
* **Usługi systemowe (`systemd`)**:
  * Podgląd statusu wybranych usług (np. `docker`, `bluetooth`, `clamav-daemon`) oraz akcje `start`, `stop`, `restart`, `enable`, `disable`.
* **Autostart i kopie zapasowe**:
  * Zarządzanie wpisami w `~/.config/autostart` (włączanie/wyłączanie, wyszukiwarka plików `.desktop`).
  * Tworzenie i przywracanie kopii zapasowych konfiguracji aplikacji oraz wpisów autostartu.

## Architektura i struktura menu

Aplikacja tworzy **dwa niezależne indykatory** w górnym pasku GNOME (wygenerowane bezpośrednio na podstawie `build_menu()` oraz `build_ufw_indicator_menu()`):

```text
[1. Główny aplet: Flaga kraju + "CPU XX%  RAM XX%  [XX] 🟢/🟠/🔴"]
├── Kraj/IP: PL — Polska | IP: xxx.xxx.xxx.xxx
├── Sprawdź teraz
│
├── Sieć i transfer
│   ├── 📶  Sesja: ↓ X MiB  ↑ Y MiB
│   ├── 🟢  Dziś: X / Y GB (Z%) [↓… ↑…]
│   ├── 🟢  Miesiąc: X / Y GB (Z%) [↓… ↑…]
│   ├── 🟢  Quota: 3.0 GB/dzień | alarm 80%
│   ├── 🔄  Resetuj licznik dzienny
│   ├── 🔄  Resetuj licznik miesięczny
│   ├── ⚙️  Ustaw quotę i alarm…
│   ├── 🩺  Kreator diagnostyki sieci…
│   ├── 📡  Połącz ponownie Wi-Fi
│   ├── 🌐  Profil DNS: <aktywny>
│   │   ├── 🌐  Profil DNS: <aktywny> (<serwery / auto>)
│   │   ├── ➕  Dodaj / zarządzaj profilami DNS…
│   │   ├── 🔄  Odśwież status DNS
│   │   ├── (•) Quad9 (filtr zagrożeń)
│   │   ├── ( ) Cloudflare (szybki)
│   │   ├── ( ) <własne / zaimportowane profile DNS>
│   │   └── ( ) VPN (domyślny tunelu/systemu)
│   ├── 📄  Log transferu (MB)
│   ├── 🔁  Restartuj DNS
│   ├── 🔁  Restartuj NetworkManager
│   └── 🛡️  Firewall
│       ├── 🟢/🔴  UFW: ON / OFF
│       ├── 🟢/🔵/🔴  Profil: Dom / Biuro / Publiczny
│       ├── Przełącz na: Dom / Biuro / Publiczny
│       ├── Profile i reguły (okno)…
│       ├── Odśwież
│       ├── Restartuj UFW
│       ├── 🔴/🟢  Ostatnie 5 blokad (N zdarzeń) • HH:MM:SS
│       │   ├── 🔴  <serwer (IP)> • <PROTO> :<PORT> (Nx)  [do 5 wierszy]
│       │   └── 📄  Otwórz pełny log zablokowanych…
│       └── 🟢  Top 5 połączeń (obciążenie łącza: N) • HH:MM:SS
│           ├── 🟢  <serwer> • <program> • <B/s (suma)> • <PROTO> :<PORT>  [do 5 wierszy]
│           └── 📄  Otwórz listę wszystkich aktywnych połączeń…
│
├── Wydajność (CPU / RAM / Swap)
│   ├── 🟢/🔵/🟡/🟠/🔴 RAM: X/Y GB (Z%)  |  Swap: X/Y MB (Z%)
│   ├── ♻️  Zwolnij Swap (swapoff / swapon)
│   ├── Największe użycie CPU (rdzeni: N)
│   │   └── 🟢/🔵/🟡/🟠/🔴  XX.X%/N rdzeni  <proces> (PID)  [Top 5]
│   │       └── Pause (SIGSTOP) / Resume (SIGCONT) / Stop (SIGTERM) / Kill (SIGKILL)
│   ├── Największe użycie RAM
│   │   └── 🟢/🔵/🟡/🟠/🔴  XXXX MB (XX.X%)  <proces> (PID)  [Top 5]
│   │       └── Pause (SIGSTOP) / Resume (SIGCONT) / Stop (SIGTERM) / Kill (SIGKILL)
│   └── Największe użycie Swap
│       └── 🟢/🔵/🟡/🟠/🔴  XXXX MB (XX.X%)  <proces> (PID)  [Top 5]
│
├── Dyski i czyszczenie
│   ├── 🧹  Skanuj czyszczenie (podgląd)
│   └── 🟢/🔵/🟡/🟠/🔴  <punkt montowania> — X / Y GB (Z%)
│
├── Usługi systemowe
│   └── 🟢/⚪  <usługa> (active / inactive)
│       └── Zatrzymaj (stop) / Uruchom (start) / Restartuj (restart) / Wyłącz autostart (disable) / Włącz autostart (enable)
│
├── Autostart i kopie
│   ├── ➕  Dodaj aplikację do autostartu…
│   ├── 📁  Otwórz folder ~/.config/autostart
│   ├── Backup autostart
│   │   ├── Utwórz backup teraz
│   │   ├── Przywróć najnowszy backup
│   │   └── Otwórz folder backupów
│   └── 🟢/⚪  <aplikacja> (włączony / wyłączony)
│       └── Włącz przy starcie / Wyłącz przy starcie
│
└── Wyjście


[2. Dedykowany indykator UFW: Ikona tarczy + "🟢 Dom / 🔵 Biuro / 🔴 Publiczny"]
├── 🟢/🔴  UFW: ON / OFF
├── 🟢/🔵/🔴  Profil: Dom / Biuro / Publiczny
├── 🔴/🟢  Ostatnie 5 blokad (N zdarzeń) • HH:MM:SS
│   ├── 🔴  <serwer (IP)> • <PROTO> :<PORT> (Nx)  [do 5 wierszy]
│   └── 📄  Otwórz pełny log zablokowanych…
├── 🟢  Top 5 połączeń (obciążenie łącza: N) • HH:MM:SS
│   ├── 🟢  <serwer> • <program> • <B/s (suma)> • <PROTO> :<PORT>  [do 5 wierszy]
│   └── 📄  Otwórz listę wszystkich aktywnych połączeń…
├── Profil: Dom / Biuro / Publiczny
├── Reguły i profile (okno)…
├── Odśwież status UFW
└── Restartuj UFW
```

## Wymagania systemowe

* **System operacyjny:** Ubuntu 22.04 / 24.04 LTS lub pokrewna dystrybucja z GNOME Shell.
* **Rozszerzenie GNOME:** [AppIndicator and KStatusNotifierItem Support](https://extensions.gnome.org/extension/615/appindicator-support/) (`gnome-shell-extension-appindicator`).
* **Python:** `3.8` lub nowszy (wykorzystuje wyłącznie bibliotekę standardową Pythona oraz `PyGObject`).
* **Pakiety systemowe:**
  * `python3-gi`, `gir1.2-gtk-3.0`, `gir1.2-ayatanaappindicator3-0.1`
  * `network-manager` (`nmcli`), `systemd-resolved` (`resolvectl`), `iproute2` (`ip`, `ss`), `ufw`, `policykit-1` (`pkexec`)

## Instalacja i uruchomienie

1. **Zainstaluj wymagane pakiety systemowe:**

   ```bash
   sudo apt update
   sudo apt install -y python3-gi gir1.2-gtk-3.0 gir1.2-ayatanaappindicator3-0.1 gnome-shell-extension-appindicator ufw network-manager
   ```

2. **Sklonuj repozytorium:**

   ```bash
   git clone https://github.com/bashservice/Indicator-network-check--gnome.git
   cd Indicator-network-check--gnome
   ```

3. **Nadaj uprawnienia wykonywania i uruchom aplikację:**

   ```bash
   chmod +x indicator-check-gnome-v14-dns-submenu.py
   ./indicator-check-gnome-v14-dns-submenu.py &
   ```

4. *(Opcjonalnie)* **Dodaj do autostartu:**
   Po uruchomieniu apletu otwórz w menu pozycję **Autostart i kopie → ➕ Dodaj aplikację do autostartu…** i wskaż ścieżkę do skryptu `indicator-check-gnome-v14-dns-submenu.py`.

## Konfiguracja i pliki danych

Aplikacja przechowuje wszystkie swoje ustawienia, logi i kopie zapasowe w katalogu użytkownika (`~/.config/vpn-country-indicator/`):

| Ścieżka | Opis |
| :--- | :--- |
| `~/.config/vpn-country-indicator/config.json` | Główny plik konfiguracyjny (interwał sprawdzania IP, monitorowane usługi `systemd`, profile UFW, zapamiętane sieci Wi-Fi, własne profile DNS, limity Quota). |
| `~/.config/vpn-country-indicator/net_usage.json` | Trwały stan liczników transferu (dzienny, miesięczny, historia 62 dni oraz identyfikator sesji rozruchowej `boot_id`). |
| `~/.config/vpn-country-indicator/net_usage.log` | Czytelny dziennik historii zużycia danych w megabajtach. |
| `~/.config/vpn-country-indicator/ufw_blocked_report.log` | Wygenerowany pełny raport zablokowanych połączeń UFW (otwierany z menu). |
| `~/.config/vpn-country-indicator/ufw_active_connections.log` | Wygenerowana lista aktywnych połączeń sieciowych (otwierana z menu). |
| `~/.config/vpn-country-indicator/flags/` | Lokalna pamięć podręczna pobranych flag krajów w formacie SVG. |
| `~/.config/vpn-country-indicator/backups/` | Katalog kopii zapasowych pliku `config.json` oraz wpisów `~/.config/autostart/*.desktop`. |

## Zastosowane technologie i bezpieczeństwo

* **Brak zewnętrznych zależności Pythona (`pip`):** Monitoring sprzętu, procesów i ruchu sieciowego realizowany jest bezpośrednio przez odczyt wirtualnego systemu plików jądra Linux (`/proc/stat`, `/proc/meminfo`, `/proc/net/dev`, `/proc/net/route`, `/proc/mounts`).
* **Nieblokujący interfejs GTK:** Zapytania sieciowe (GeoIP, odwrotny DNS PTR), analiza logów UFW oraz zmiany DNS wykonywane są w wątkach roboczych (`threading.Thread`) z bezpieczną aktualizacją UI przez `GLib.idle_add`.
* **Kontrola uprawnień (`Polkit`):** Operacje wymagające uprawnień administratora (zmiana reguł UFW, zmiana DNS przez `resolvectl`, restart usług `systemd`, `swapoff`/`swapon`) są wywoływane wyłącznie na żądanie użytkownika za pośrednictwem `pkexec`.
* **Atomowy zapis konfiguracji:** Pliki JSON zapisywane są poprzez pliki tymczasowe i operację `os.replace`, co chroni przed uszkodzeniem danych przy nagłym wyłączeniu zasilania.

---
<table>
  <tr>
    <td width="50%">
      <video src="https://github.com/user-attachments/assets/4b6614f8-4e9b-47c6-ac01-5249425c9c7b" width="100%" controls></video>
    </td>
    <td width="50%">
      <video src="https://github.com/user-attachments/assets/20c962ab-f66e-47f0-8bfc-7033473574ea" width="100%" controls></video>
    </td>
  </tr>
</table>

https://github.com/user-attachments/assets/eafd2327-a7ef-46dd-ab49-e14a821e453d

---

## Zastosowane technologie i bezpieczeństwo

- **Brak zewnętrznych zależności Pythona (`pip`):** Monitoring sprzętu, procesów i ruchu sieciowego realizowany jest bezpośrednio przez odczyt wirtualnego systemu plików jądra Linux (`/proc/stat`, `/proc/meminfo`, `/proc/net/dev`, `/proc/net/route`, `/proc/mounts`).
- **Nieblokujący interfejs GTK:** Zapytania sieciowe (GeoIP, odwrotny DNS PTR), analiza logów UFW oraz zmiany DNS wykonywane są w wątkach roboczych (`threading.Thread`) z bezpieczną aktualizacją UI przez `GLib.idle_add`.
- **Kontrola uprawnień (`Polkit`):** Operacje wymagające uprawnień administratora (zmiana reguł UFW, zmiana DNS przez `resolvectl`, restart usług `systemd`, `swapoff`/`swapon`) są wywoływane wyłącznie na żądanie użytkownika za pośrednictwem `pkexec`.
- **Atomowy zapis konfiguracji:** Pliki JSON zapisywane są poprzez pliki tymczasowe i operację `os.replace`, co chroni przed uszkodzeniem danych przy nagłym wyłączeniu zasilania.

---

## Licencja

Projekt udostępniany jest na licencji **MIT** w modelu pracy hybrydowej (człowiek + AI). Szczegóły, informacje o użytych zależnościach oraz uwagi dotyczące możliwości zmian licencji i zewnętrznych źródeł danych znajdują się w pliku `LICENSE`.
