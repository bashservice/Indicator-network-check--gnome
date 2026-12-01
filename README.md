# Indicator Network VPN Check 

Lekka aplikacja dla Linuksa, która wyświetla w zasobniku systemowym publiczny adres IP oraz przypisany do niego kraj. Może być przydatna do sprawdzenia, czy połączenie VPN zmieniło widoczny z internetu adres IP.

https://github.com/user-attachments/assets/4b6614f8-4e9b-47c6-ac01-5249425c9c7b

## Funkcje

- Pokazuje kraj i publiczny adres IP w menu oraz ikonę z flagą kraju.
- Sprawdza adres IP automatycznie co 60 sekund lub na żądanie.
- Pobiera geolokalizację ponownie tylko wtedy, gdy publiczny adres IP się zmieni.
- Udostępnia podstawową diagnostykę sieci: stan wybranych usług, aktywne połączenia VPN, interfejsy tunelowe, trasę, ping i DNS.
- Pozwala ponownie połączyć Wi-Fi oraz — po potwierdzeniu i autoryzacji — zrestartować `systemd-resolved` lub NetworkManager.

## Wymagania

- Linux z graficznym środowiskiem obsługującym wskaźniki Ayatana/AppIndicator.
- Python 3.
- GTK 3, PyGObject oraz Ayatana AppIndicator 3.
- NetworkManager i narzędzia systemowe używane przez diagnostykę, m.in. `nmcli`, `ip`, `ping`, `getent` i `systemctl`.
- `pkexec` oraz `systemctl`, jeśli chcesz korzystać z opcji restartowania usług.

## Instalacja zależności

Na Debianie lub Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-gi gir1.2-gtk-3.0 \\
  gir1.2-ayatanaappindicator3-0.1 network-manager \\
  iproute2 iputils-ping
