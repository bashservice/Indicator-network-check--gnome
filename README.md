

# Indicator Network VPN Check

Lekka aplikacja dla Linuksa, która wyświetla w zasobniku systemowym publiczny adres IP oraz przypisany do niego kraj. Może być przydatna do sprawdzenia, czy połączenie VPN zmieniło widoczny z internetu adres IP. Wraz z rozwojem projektu wskaźnik rozrósł się o lokalny monitor zasobów (CPU, RAM oraz Swap), podgląd dysków z bezpiecznym podglądem czyszczenia, zarządzanie wybranymi usługami `systemd`, obsługę autostartu z kopiami zapasowymi oraz niezależny wskaźnik zapory sieciowej UFW.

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

## Funkcje

- **Kraj, IP i flaga:** Pokazuje kraj i publiczny adres IP w menu oraz ikonę z flagą kraju (pobieraną i zapisywaną lokalnie w `~/.config/vpn-country-indicator/flags/`). Sprawdza adres IP automatycznie (domyślnie co 60 sekund) lub na żądanie i pobiera geolokalizację ponownie tylko wtedy, gdy publiczny adres IP się zmieni. Aplikacja działa także w trybie offline w zakresie funkcji lokalnych.
- **Diagnostyka i akcje sieciowe:** Udostępnia diagnostykę sieci (stan wybranych usług, aktywne połączenia VPN, interfejsy tunelowe, trasę, ping i DNS), pozwala ponownie połączyć Wi-Fi oraz — po potwierdzeniu i autoryzacji — zrestartować `systemd-resolved` lub `NetworkManager`.
- **Firewall (UFW):** Posiada podmenu zapory sieciowej oraz osobny wskaźnik stanu w zasobniku z odświeżaniem i przeładowywaniem reguł (`pkexec ufw reload`).
- **Monitor CPU / RAM i Swap:** Wyświetla bieżące zużycie CPU i RAM na belce wskaźnika oraz listy top 5 procesów pod kątem CPU (z podaniem liczby rdzeni, np. `% / X rdzeni`), RAM oraz Swap, z możliwością wysyłania sygnałów (`SIGSTOP`, `SIGCONT`, `SIGTERM`, `SIGKILL`) oraz zwalniania Swap (`swapoff -a && swapon -a`).
- **Dyski i podgląd czyszczenia:** Pokazuje zajętość zamontowanych partycji oraz udostępnia w podmenu **Dyski → Czyszczenie dysku → Skanuj (podgląd)** bezpieczne zliczanie rozmiarów wybranych kategorii bez usuwania plików w głównym skrypcie (pełniejsze testy kasowania prowadzone są osobno w skrypcie `czyszczenie.py` na maszynie wirtualnej).
- **Usługi i Autostart:** Pozwala sterować wybranymi usługami `systemd` (`start`, `stop`, `restart`, `enable`, `disable`) oraz zarządzać wpisami `.desktop` w `~/.config/autostart` (włączanie/wyłączanie, wyszukiwanie plików `.desktop`, dodawanie nowych wpisów oraz tworzenie i przywracanie kopii zapasowych konfiguracji i autostartu).

## Co było aktualizowane (względem v1)

- **Własny moduł monitora (`LinuxSystemMonitor`) zamiast `psutil`:** Odczyt CPU, pamięci RAM i Swap, procesów oraz partycji oparto na własnym kodzie czytającym `/proc` oraz `os.statvfs`, co usuwa zewnętrzną zależność od `psutil`.
- **Skalowanie CPU względem liczby rdzeni i obsługa Swap:** Poprawiono liczenie obciążenia procesów tak, aby uwzględniało liczbę rdzeni procesora, oraz dodano podgląd użycia Swap i jego zwalnianie.
- **Wersja jednotorowa / scalona (`indicator.py`):** Całość połączono w samowystarczalny skrypt, który może działać niezależnie od połączenia sieciowego dla funkcji lokalnych.
- **Bezpieczny skan czyszczenia w głównym wskaźniku:** W menu dysków dodano wyłącznie podgląd (`Skanuj`), odseparowując operacje kasowania na potrzeby testów w środowisku wirtualnym (`czyszczenie.py`).
- **Backup autostartu i konfiguracji:** Dodano tworzenie oraz przywracanie migawek `~/.config/autostart` i `config.json`.
- **Dokumentacja i licencja hybrydowa:** Uzupełniono `README.md` oraz plik `LICENSE` (licencja MIT dla wkładu hybrydowego człowiek + AI wraz z informacjami o użytych komponentach i możliwości zmian w przyszłości).

## Wymagania

- Linux z graficznym środowiskiem obsługującym wskaźniki Ayatana/AppIndicator.
- Python 3.
- GTK 3, PyGObject (`python3-gi`, `gir1.2-gtk-3.0`) oraz Ayatana AppIndicator 3 (`gir1.2-ayatanaappindicator3-0.1`).
- `NetworkManager` oraz narzędzia systemowe używane przez diagnostykę i funkcje dodatkowe, m.in. `nmcli`, `ip`, `ping`, `getent`, `systemctl`, `grep`, `xdg-open` oraz `ufw`.
- `pkexec` (oraz opcjonalnie `swapoff` / `swapon`), jeśli chcesz korzystać z akcji wymagających uprawnień administratora.

## Instalacja zależności

Na Debianie lub Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-gi gir1.2-gtk-3.0 \
  gir1.2-ayatanaappindicator3-0.1 network-manager \
  iproute2 iputils-ping
```

## Licencja

Projekt udostępniany jest na licencji **MIT** w modelu pracy hybrydowej (człowiek + AI). Szczegóły, informacje o użytych zależnościach oraz uwagi dotyczące możliwości zmian licencji i zewnętrznych źródeł danych znajdują się w pliku `LICENSE`.
