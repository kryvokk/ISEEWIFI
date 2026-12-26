# lantern 🔦

**Разведчик локальной сети для Termux (Android) на Go.** TUI-инструмент без root:
находит устройства в твоём Wi-Fi, открытые порты, баннеры сервисов, TLS-сертификаты,
имена из mDNS/SSDP, определяет производителя по MAC и угадывает тип устройства.
Помнит историю и подсвечивает **новые устройства** в сети (мини-IDS для дома).

```
██▓     ██████ ▓█████ ▓█████     █     █░ ██▓  █████▒██▓
▓██▒   ▒██    ▒ ▓█   ▀ ▓█   ▀    ▓█░ █ ░█░▓██▒▓██   ▒▓██▒
...  (полный логотип печатается при запуске)
```

## Установка (Termux)

```bash
pkg install golang termux-api      # + приложение Termux:API из F-Droid
go build -o lantern ./cmd/lantern
./lantern
```

Один статический бинарник, без root и без nmap. Пакет `termux-api` и приложение
**Termux:API** желательны: из них берутся имя Wi-Fi, уведомления и свой IP для
автоопределения сети (на Android 11+ netlink приложениям запрещён). Без них
`lantern` всё равно попробует определить IP запасными способами, а сеть можно
задать вручную через `-targets`.

## Тесты

```bash
go test ./...        # юнит-тесты: парсинг целей/портов, Store, эвристики, TUI-хелперы
```

## Запуск

```bash
./lantern                                   # скан своей Wi-Fi сети (/24) + TUI
./lantern -targets 192.168.1.0/24           # указать сеть вручную
./lantern -ports 22,80,443,8080             # свои порты
./lantern -no-tui -o report.json            # без интерфейса: JSON в stdout + отчёт
./lantern -w 64 -t 300ms                    # меньше воркеров/таймаут (экономия батареи)
./lantern -no-banner                        # только порты, без баннеров/TLS
./lantern -no-discovery                     # без mDNS/SSDP
./lantern -no-notify                        # без уведомлений Termux
```

### Клавиши в TUI

| Клавиша | Действие |
|---|---|
| `↑` / `↓` (или `k` / `j`) | выбрать устройство / прокрутка карточки |
| `Enter` | открыть карточку устройства |
| `Esc` | назад к списку |
| `r` | повторный скан |
| `q` / `Ctrl+C` | выход |

## Флаги

| Флаг | По умолчанию | Что делает |
|---|---|---|
| `-targets` | авто (Wi-Fi /24) | IP/CIDR через запятую |
| `-ports` | 20 портов | список портов через запятую |
| `-w` | 96 | одновременных TCP-проверок |
| `-t` | 500ms | таймаут одной проверки |
| `-banner-timeout` | 1500ms | таймаут баннера/HTTP/TLS |
| `-o` | — | путь JSON-отчёта |
| `-state` | `~/.lantern/state.json` | история устройств |
| `-no-tui` | false | режим без интерфейса (JSON в stdout) |
| `-no-banner` | false | отключить баннеры/TLS |
| `-no-discovery` | false | отключить mDNS/SSDP |
| `-no-notify` | false | отключить уведомления |

## Как это работает

1. **Поиск целей** (`internal/scan/targets.go`): берём приватный IPv4-интерфейс
   (на телефоне — `wlan*`), сканируем `/24` вокруг своего адреса.
2. **TCP connect-скан** (`internal/scan/scan.go`): пул горутин на `errgroup.SetLimit`.
   `Dial` успешен → порт открыт. Никаких raw-сокетов — root не нужен.
3. **Баннеры** (`internal/scan/banner.go`): SSH/RTSP-баннеры читаем «как есть»;
   на HTTP-портах делаем GET и достаём `Server` + `<title>`; на TLS-портах — handshake
   и разбор сертификата (`CN`, `Issuer`, срок) даже с самоподписанными.
4. **mDNS/SSDP** (`internal/discovery`): шлём PTR-запросы по списку сервисов
   (`_googlecast`, `_airplay`, `_ipp`, `_ssh`, ...) и `M-SEARCH ssdp:all`,
   из ответов достаём имена и модели.
5. **Фингерпринт** (`internal/fingerprint`): OUI-таблица (`oui.csv`) → производитель,
   эвристики по портам/баннерам/вендору → тип (камера, принтер, роутер, IoT...).
6. **Watch-режим** (`internal/watch`): история в `~/.lantern/state.json`. Если ключа
   (`MAC|IP` или `ip|IP`) там нет — устройство новое: жёлтая ★ в таблице +
   уведомление через `termux-notification`.
7. **TUI** (`internal/tui`): Bubble Tea + Lip Gloss. Состояние меняется только
   в `Update`, сканер общается с интерфейсом через канал событий.

## Структура проекта

```
cmd/lantern/main.go              точка входа, флаги, сборка всего вместе
internal/logo/logo.go            ASCII-логотип при запуске
internal/model/model.go          общие типы: Event, Device, Store (редьюсер)
internal/scan/scan.go            сканер: пул воркеров, события прогресса
internal/scan/targets.go         цели, ARP, список портов
internal/scan/banner.go          баннеры, HTTP, TLS
internal/discovery/discovery.go  mDNS (miekg/dns) и SSDP
internal/fingerprint/            OUI (oui.csv) + эвристики типа устройства
internal/watch/watch.go          история устройств, новые устройства
internal/report/report.go        JSON-отчёт
internal/platform/termux/        Termux:API: Wi-Fi, уведомления
internal/tui/tui.go              TUI на Bubble Tea
```

## Чему учит проект

- сетевое программирование: TCP connect, HTTP, TLS, DNS/mDNS, UDP multicast, ARP;
- конкурентность в Go: пул воркеров (`errgroup.SetLimit`), `context`, атомарные счётчики;
- паттерн Elm (Model–Update–View) и TUI на Bubble Tea;
- работа с бинарными протоколами через `miekg/dns`;
- Android/Termux-ограничения: нет root, нет raw-сокетов, multicast может резаться.

## Ограничения и честные предупреждения

- **Только своя сеть.** Сканируй сети, которыми владеешь или на сканирование которых
  есть разрешение. Не сканируй сети соседей, публичный Wi-Fi и сети операторов.
- Без root недоступны ICMP-ping, ARP-инжект и raw-сокеты — только TCP connect и UDP.
- На Android 11+ SELinux запрещает приложениям netlink: `net.Interfaces()` падает
  с `netlinkrib: permission denied`. Поэтому `lantern` берёт свой IP из
  `termux-wifi-connectioninfo`, затем из `getprop dhcp.wlan0.ipaddress`, затем
  через UDP-`connect()` (ядро само выбирает исходящий адрес). Маска в запасных
  путях считается `/24`; надёжнее всего — установить Termux:API или указать
  `-targets` вручную.
- На Android 10+ `/proc/net/arp` может быть закрыт → MAC/вендор иногда пустые
  (пробуем запасной вариант `ip neigh`).
- Multicast (mDNS/SSDP) на части прошивок режется — тогда имена не найдутся,
  это не ошибка.
- Телефоны часто не имеют открытых портов, поэтому в таблице могут не появиться
  (если только не ответят на mDNS/SSDP).
- OUI-таблица в `oui.csv` — курируемая подборка, а не полный список IEEE.
- Эвристики типов устройств могут ошибаться — это подсказка, а не вердикт.
- Уведомления и имя Wi-Fi требуют приложения **Termux:API** из F-Droid.
- Bubble Tea v1 при старте спрашивает у терминала цвет фона (OSC 11). Termux
  отвечает мгновенно; в «тупом» терминале без поддержки OSC 11 запуск может
  задержаться до 5 секунд (особенность библиотеки, не сканера).
