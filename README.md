<div align="center">
  <img src="icons/icon.png" alt="Foidy OpenWay" width="96" height="96" />
  <h1>Foidy OpenWay</h1>
  <p>
    <a href="#-русский"><strong>Русский</strong></a> ·
    <a href="#-english"><strong>English</strong></a>
  </p>
  <p>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20(x64)-0078D6?style=flat-square" alt="Windows 10/11 x64" />
    <img src="https://img.shields.io/badge/Driver-WinDivert%202.2.2-3B82F6?style=flat-square" alt="WinDivert 2.2.2" />
    <img src="https://img.shields.io/badge/License-AGPL--3.0-10B981?style=flat-square" alt="AGPL-3.0" />
    <img src="https://img.shields.io/badge/Telemetry-Zero-10B981?style=flat-square" alt="Zero Telemetry" />
  </p>
  <p>
    <a href="https://github.com/foidy/OpenWay/releases/latest/download/FoidyOpenWay_Setup.exe">
      <img src="https://img.shields.io/badge/%E2%86%93%20%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C%20%C2%B7%20Download-10B981?style=for-the-badge" alt="Скачать / Download Foidy OpenWay" height="42" />
    </a>
    <br />
    <sub>Windows 10/11 (x64) · <code>FoidyOpenWay_Setup.exe</code> · <a href="https://github.com/foidy/OpenWay/releases/latest">Все релизы / Releases</a></sub>
  </p>
</div>

---

## 🌐 Русский

**Foidy OpenWay** – приложение для Windows, восстанавливающее стабильное соединение с веб-сервисами и онлайн-играми при сетевой фильтрации пакетов (DPI) без снижения скорости интернета и без смены IP-адреса.

### ✨ Возможности

- **Автоподбор под провайдера** – в один клик тестирует профили и выбирает оптимальный вариант под вашу сеть без ручной настройки.
- **Списки сервисов и исключений** – готовые категории (**YouTube / Google**, **Discord**, **Telegram Web**, соцсети, стриминг, разработка, **игры**: Photon, Steam, Riot, Roblox, Epic, EA, Blizzard и др.) + удобное добавление своих ссылок, внешних списков и локальных файлов (`.json`, `.txt`, `.list`). Российские банки, Госуслуги и локальные сети всегда работают напрямую.
- **Антиреклама и защита DNS** – локально фильтрует рекламу и трекеры без изменения системных настроек DNS Windows. Поддерживает защищённый DNS (DoH) для зарубежных доменов.
- **Управление файлом `hosts`** – подключение и обновление внешних списков `hosts` по ссылке (включая GitHub / raw) с группировкой по `#`-секциям, добавление своих записей, управление системными строками и пакетное сохранение одной кнопкой. Управляемый блок помечается маркерами OpenWay и автоматически исключается из DPI-обхода во избежание конфликтов.
- **Прокси для Telegram Desktop** – встроенный локальный прокси с автоподбором порта и подключением в один клик.
- **Опциональная поддержка Cloudflare WARP** – быстрое управление официальным сторонним клиентом Cloudflare WARP прямо из OpenWay и трея (установка в один клик, автоматическая пауза основного обхода на время работы WARP и учёт исключений OpenWay).
- **Диагностика сети** – проверяет службу OpenWay, сетевой драйвер, DNS, сторонние конфликтующие записи в `hosts` (с резервной копией на Рабочий стол) и активные VPN. Есть кнопка быстрого сброса драйвера.
- **Автономное оформление и связь с FoidyHub** – 3 темы (**Монохром**, **Фиолетовая**, **Контрастная OLED**), тёмный / светлый / системный режим, высокий контраст и язык (**Русский / English**). Если установлен [FoidyHub](https://github.com/foidy/FoidyHub), можно включить синхронизацию оформления.
- **Без телеметрии** – настройки и списки сайтов хранятся только локально на вашем ПК.

---

### 📦 Установка и обновления

<p>
  <a href="https://github.com/foidy/OpenWay/releases/latest/download/FoidyOpenWay_Setup.exe">
    <img src="https://img.shields.io/badge/%E2%86%93%20%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C%20Foidy%20OpenWay-10B981?style=for-the-badge" alt="Скачать Foidy OpenWay (Windows x64)" height="38" />
  </a>
</p>

1. Нажмите кнопку выше, чтобы сразу скачать **`FoidyOpenWay_Setup.exe`** (актуальная версия), либо откройте страницу [GitHub Releases](https://github.com/foidy/OpenWay/releases/latest) или установите через [FoidyHub](https://github.com/foidy/FoidyHub).
2. Запустите установщик – он установит программу в `C:\Program Files\Foidy OpenWay`, зарегистрирует фоновую службу и создаст ярлыки.
3. При первом включении OpenWay автоматически загрузит официальный сетевой драйвер и предложит автоподбор под вашего провайдера.

Новые версии проверяются автоматически (или вручную в **Настройки → О программе → Проверить обновления**) и устанавливаются с автоматическим перезапуском приложения. Если установлен [FoidyHub](https://github.com/foidy/FoidyHub), обновлять и запускать OpenWay можно и прямо из него.

> **Антивирус:** из-за работы драйвера WinDivert с сетевыми пакетами Windows Defender и некоторые антивирусы иногда выдают ложное срабатывание (`HackTool` / `PUA:Win32/WinDivert`). При необходимости добавьте `C:\Program Files\Foidy OpenWay` и `C:\ProgramData\FoidyOpenWay\driver` в исключения.

---

### 🛡️ Фоновая служба Foidy OpenWay

Для запуска сетевого драйвера **WinDivert** и безопасного изменения системного файла `hosts` Windows требует системных прав, поэтому OpenWay разделён на **фоновую службу (`FoidyOpenWayService`)** и **обычное приложение**:

- Права Администратора запрашиваются только один раз при установке (или при первом запуске, если служба ещё не установлена).
- Состояние службы отображается во вкладке **Диагностика**.

**Безопасность:**
- Служба не открывает сетевые порты и принимает команды только от локального приложения на этом компьютере.
- Драйвер WinDivert не вшит в установщик – он скачивается напрямую из официальных релизов [`basil00/WinDivert`](https://github.com/basil00/WinDivert/releases) в `C:\ProgramData\FoidyOpenWay\driver`.
- Когда обход выключен или приложение закрыто, драйвер полностью остановлен и трафик идёт напрямую.
- При удалении программы служба и драйвер удаляются автоматически.
- Весь исходный код открыт под лицензией **GNU AGPL v3.0**.

---

### ❓ Почему ChatGPT, Claude, Copilot и Spotify недоступны?

Сетевая фильтрация пакетов (DPI) и региональные ограничения на стороне самого сервиса (GeoIP) работают по-разному:

| Тип ограничения | Как работает | Поможет ли OpenWay? | Примеры |
| :--- | :--- | :---: | :--- |
| **Фильтрация пакетов (DPI)** | Оборудование на маршруте замедляет или обрывает соединение | **Да** | YouTube, Discord, SoundCloud, Twitch, игровые серверы |
| **Ограничение по IP (GeoIP)** | Сервер самого сервиса видит ваш реальный IP и отклоняет запрос (`403`) | **Нет** | **ChatGPT**, **Claude**, **Copilot**, **Spotify** (вход и проверка региона), **Midjourney**, часть сервисов **Google AI** |

- **Foidy OpenWay – не VPN и не прокси.** Программа не меняет ваш внешний IP-адрес – благодаря этому сохраняются полная скорость канала, низкий пинг в играх и прямой доступ к российским сервисам.
- Для сервисов с проверкой региона по IP (ИИ-платформы, авторизация в Spotify) нужен VPN, прокси или Smart-DNS. Не держите VPN и OpenWay включёнными одновременно, чтобы избежать конфликтов сети.
- Для **Telegram Desktop** в OpenWay встроен отдельный локальный прокси-мост (подключается одной кнопкой на главном экране).

---

### 📄 Лицензия

- Лицензия: **GNU Affero General Public License v3.0 (AGPL-3.0)** – см. [LICENSE](LICENSE) и [NOTICE](NOTICE) (условия разделов 7(b) и 7(e) по сохранению авторства **Foidy Technologies / foidy** и товарным знакам).
- Сетевой драйвер: **WinDivert v2.2.2** (Copyright © basil00, [reqrypt.org/windivert.html](https://reqrypt.org/windivert.html), LGPLv3 / GPLv2+).
- Опциональная интеграция с **Cloudflare WARP**: **Cloudflare** и **Cloudflare WARP** являются товарными знаками Cloudflare, Inc. Foidy OpenWay не связан с Cloudflare и не содержит в своём составе бинарников или установщика WARP – при желании официальный клиент загружается пользователем напрямую из официальных источников Cloudflare / Winget и регулируется [условиями использования Cloudflare](https://www.cloudflare.com/application/terms/).
- Внешние списки `hosts`: Foidy OpenWay не включает и не предустанавливает сторонние списки `hosts`. Любые внешние ссылки и пользовательские записи добавляются пользователем вручную и записываются в системный файл `hosts` только после явного подтверждения. Foidy OpenWay не контролирует сторонние источники и не несёт ответственности за их доступность, достоверность или безопасность указанных в них IP-адресов.
- Все сторонние товарные знаки, логотипы, названия продуктов и домены, упоминаемые для совместимости, определения конфликтов или маршрутизации, принадлежат их правообладателям. Пользователь самостоятельно несёт ответственность за соблюдение применимого законодательства и условий использования сторонних сервисов.

---

## 🌐 English

**Foidy OpenWay** is a standalone Windows app that restores stable connections to web services and online games affected by packet-level filtering (DPI) without reducing speed or changing your IP address.

No FoidyHub installation is required. Includes one-click ISP auto-tuning, flexible site and exclusion lists, `hosts` file management, local AdBlocker, DNS protection, Telegram Desktop proxy, diagnostics, and automatic updates.

### ✨ Features

- **ISP Auto-Tuning** – benchmarks profiles and selects the best setup for your connection in one click.
- **Site & Exclusion Lists** – built-in categories (**YouTube / Google**, **Discord**, **Telegram Web**, Social, Streaming, Dev, **Games**: Photon, Steam, Riot, Roblox, Epic, EA, Blizzard, etc.) plus custom domains, external lists, and local files (`.json`, `.txt`, `.list`). Banking and local networks always stay direct.
- **AdBlocker & DNS Protection** – filters ads and trackers locally without changing Windows DNS settings, with optional DNS-over-HTTPS (DoH) for international domains.
- **`hosts` File Manager** – subscribe to and refresh external `hosts` lists by URL (including GitHub / raw) grouped by `#` sections, add custom entries, toggle existing system lines, and save changes in one batch. Managed entries are isolated with OpenWay markers and automatically excluded from DPI desync to avoid conflicts.
- **Telegram Desktop Proxy** – built-in local proxy with automatic port selection and one-click setup.
- **Optional Cloudflare WARP Support** – quick control of the official third-party Cloudflare WARP client from OpenWay and the system tray (one-click install, automatic pause of the main bypass while WARP is active, and OpenWay exclusion routing).
- **Diagnostics** – checks the OpenWay background service, network driver, DNS, third-party `hosts` overrides (with Desktop backup), and active VPNs, plus one-click driver reset.
- **Standalone Appearance & Optional FoidyHub Sync** – 3 themes (**Monochrome**, **Purple**, **High Contrast OLED**), Dark / Light / System modes, High Contrast, and RU / EN interface. Optional FoidyHub sync is available if FoidyHub is installed (off by default).
- **Zero Telemetry** – all settings and lists remain strictly local on your PC.

### 📦 Installation & Updates

<p>
  <a href="https://github.com/foidy/OpenWay/releases/latest/download/FoidyOpenWay_Setup.exe">
    <img src="https://img.shields.io/badge/%E2%86%93%20Download%20Foidy%20OpenWay-10B981?style=for-the-badge" alt="Download Foidy OpenWay (Windows x64)" height="38" />
  </a>
</p>

1. Click the button above to download **`FoidyOpenWay_Setup.exe`** directly (latest version), or grab it from [GitHub Releases](https://github.com/foidy/OpenWay/releases/latest) / **FoidyHub**.
2. Run the installer – it installs to `C:\Program Files\Foidy OpenWay`, registers the background service, and creates shortcuts.
3. On first use, OpenWay downloads the official WinDivert driver and offers ISP auto-tuning.

Updates are checked automatically (or manually under **Settings → About → Check for Updates**) and installed with automatic restart.

> **Antivirus note:** Because WinDivert processes network packets, Windows Defender or other antivirus tools may occasionally trigger a false positive (`HackTool` / `PUA:Win32/WinDivert`). If needed, add `C:\Program Files\Foidy OpenWay` and `C:\ProgramData\FoidyOpenWay\driver` to exclusions.

### 🛡️ Foidy OpenWay Background Service

Windows requires system privileges to run the **WinDivert** driver and safely manage or recover the `hosts` file. OpenWay separates this into a **background service (`FoidyOpenWayService`)** and a **standard desktop app**:

- Administrator permission is only needed once during installation (or first launch if the service is not yet installed).
- Service health is shown on the **Diagnostics** tab.
- Windows Startup uses the standard startup entry visible in **Task Manager → Startup**.

**Security:**
- No network ports are opened – the service only accepts local commands from the desktop app on the same machine.
- WinDivert is downloaded directly from official [`basil00/WinDivert`](https://github.com/basil00/WinDivert/releases) releases into `C:\ProgramData\FoidyOpenWay\driver` and is never bundled or modified.
- When bypass is off or OpenWay is closed, the driver is stopped and all traffic flows directly.
- Uninstalling OpenWay automatically removes both the service and driver entry.
- Fully open source under **GNU AGPL v3.0**.

### ❓ Why ChatGPT, Claude, Copilot & Spotify Are Unavailable

- **Packet filtering (DPI) – solved by OpenWay:** network equipment slows or drops connections (YouTube, Discord, SoundCloud, Twitch, game servers). OpenWay keeps your real IP, full speed, and low ping.
- **GeoIP restrictions – requires IP change:** services such as **ChatGPT**, **Claude**, **Copilot**, **Spotify** (login & region checks), **Midjourney**, and some **Google AI** endpoints check your external IP address on their servers (`403`). Because OpenWay is not a VPN or external proxy, use a VPN, proxy, or Smart-DNS for those services (avoid running a VPN at the same time as OpenWay).

### 📄 License

Licensed under **GNU Affero General Public License v3.0 (AGPL-3.0)** – see [LICENSE](LICENSE) and [NOTICE](NOTICE) (including Section 7(b) attribution and Section 7(e) trademark terms for **Foidy Technologies**). Uses **WinDivert v2.2.2** (LGPLv3 / GPLv2+).

Optional **Cloudflare WARP** integration: **Cloudflare** and **Cloudflare WARP** are trademarks of Cloudflare, Inc. Foidy OpenWay is not affiliated with or endorsed by Cloudflare, Inc., and does not bundle or redistribute any Cloudflare binaries or installers. When enabled by the user, the official client is obtained directly from official Cloudflare / Winget sources and is governed by the [Cloudflare Application Terms of Service](https://www.cloudflare.com/application/terms/).

External `hosts` lists: Foidy OpenWay does not bundle or pre-configure any third-party `hosts` lists. Any external URLs or custom entries are added by the user and written to the system `hosts` file only upon explicit confirmation. Foidy OpenWay does not control third-party sources and is not responsible for their availability, accuracy, or the security of any IP addresses they specify.

All third-party trademarks, logos, product names, and domain names referenced for compatibility, conflict detection, or routing belong to their respective owners. Users are solely responsible for ensuring their use complies with applicable local laws and the terms of third-party services.
