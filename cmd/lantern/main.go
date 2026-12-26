// Команда lantern — разведчик локальной сети для Termux (Android).
//
// Что делает:
//   - находит устройства в локальной сети (TCP connect-скан, без root);
//   - читает баннеры сервисов, HTTP-заголовки и TLS-сертификаты;
//   - узнаёт имена устройств через mDNS и SSDP;
//   - определяет производителя по MAC (OUI) и угадывает тип устройства;
//   - помечает новые устройства (watch-режим) и шлёт уведомление в Termux.
//
// Запуск:  lantern [флаги]
// Справка: lantern -h
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"lantern/internal/fingerprint"
	"lantern/internal/logo"
	"lantern/internal/model"
	"lantern/internal/platform/termux"
	"lantern/internal/report"
	"lantern/internal/scan"
	"lantern/internal/tui"
	"lantern/internal/watch"
)

func main() {
	// --- Флаги командной строки -------------------------------------------
	targetsFlag := flag.String("targets", "", "IP или CIDR через запятую (по умолчанию — автоопределение сети /24)")
	portsFlag := flag.String("ports", "", "порты через запятую (по умолчанию — встроенный список из 23 портов)")
	workers := flag.Int("w", 96, "сколько TCP-проверок выполнять одновременно")
	timeout := flag.Duration("t", 500*time.Millisecond, "таймаут одной TCP-проверки")
	bannerTimeout := flag.Duration("banner-timeout", 1500*time.Millisecond, "таймаут получения баннера / HTTP / TLS")
	reportPath := flag.String("o", "", "путь для JSON-отчёта (например, report.json)")
	statePath := flag.String("state", watch.DefaultPath(), "файл истории устройств для watch-режима")
	noTUI := flag.Bool("no-tui", false, "без интерфейса: провести скан и вывести JSON в stdout")
	noDiscovery := flag.Bool("no-discovery", false, "отключить mDNS/SSDP/NetBIOS-разведку")
	noBanners := flag.Bool("no-banner", false, "не собирать баннеры, HTTP и TLS-сертификаты")
	noPing := flag.Bool("no-ping", false, "не пинговать цели по ICMP")
	noNotify := flag.Bool("no-notify", false, "не отправлять уведомление о новых устройствах")
	flag.Parse()

	// --- Логотип -----------------------------------------------------------
	// В TUI-режиме печатаем в stdout (пользователь увидит его до входа
	// в полноэкранный интерфейс). В -no-tui режиме — в stderr, чтобы stdout
	// остался чистым JSON, который можно передать в jq или другой скрипт.
	if *noTUI {
		logo.Print(os.Stderr)
	} else {
		logo.Print(os.Stdout)
	}

	// --- Wi-Fi (необязательно): имя сети для TUI и IP-подсказка для Termux ---
	// На Android 11+ netlink запрещён, и net.Interfaces() падает; тогда
	// LocalTargets берёт IP из termux-wifi-connectioninfo (Termux:API).
	wifi, wifiErr := termux.Wifi()
	ssid := ""
	var wifiIP net.IP
	if wifiErr == nil {
		ssid = wifi.SSID
		if wifi.IP != "" {
			wifiIP = net.ParseIP(strings.TrimSpace(wifi.IP))
		}
	}

	// --- Цели сканирования --------------------------------------------------
	var targets []string
	var iface, subnet string
	if *targetsFlag != "" {
		var err error
		targets, err = scan.ParseTargets(*targetsFlag)
		if err != nil {
			fatalf("ошибка в -targets: %v", err)
		}
	} else {
		var err error
		targets, iface, subnet, err = scan.LocalTargets(wifiIP)
		if err != nil {
			fatalf("не удалось определить сеть: %v\nУстанови Termux:API или укажи сеть вручную, например: -targets 192.168.1.0/24", err)
		}
	}

	// --- Порты ----------------------------------------------------------------
	ports := scan.DefaultPorts
	if *portsFlag != "" {
		p, err := scan.ParsePorts(*portsFlag)
		if err != nil {
			fatalf("ошибка в -ports: %v", err)
		}
		ports = p
	}

	// --- Настройки сканера ----------------------------------------------------
	opts := scan.Options{
		Targets:       targets,
		Ports:         ports,
		Workers:       *workers,
		Timeout:       *timeout,
		BannerTimeout: *bannerTimeout,
		GrabBanners:   !*noBanners,
		Discovery:     !*noDiscovery,
		Ping:          !*noPing,
	}

	// runScan — единая точка запуска скана для TUI и для -no-tui.
	// Каждый вызов (в том числе повторный по клавише r) создаёт новый Scanner.
	runScan := func(ctx context.Context, out chan<- model.Event) {
		scan.New(opts, out).Run(ctx)
	}

	// notify — отправлять ли уведомление о новых устройствах.
	notify := !*noNotify && termux.NotificationsAvailable()

	// finish вызывается один раз после завершения каждого скана.
	// Здесь мы «доводим» устройства (вендор, тип), сохраняем историю,
	// при необходимости пишем JSON-отчёт и шлём уведомление.
	finish := func(store *model.Store) {
		devices := store.Sorted()
		for _, d := range devices {
			fingerprint.Apply(d)
			d.SortPorts()
		}

		fresh, err := watch.CompareAndSave(*statePath, devices)
		if err != nil {
			fmt.Fprintln(os.Stderr, "lantern: не удалось сохранить историю:", err)
		}

		if *reportPath != "" {
			rep := report.Report{
				GeneratedAt: time.Now(),
				Interface:   iface,
				Subnet:      subnet,
				SSID:        ssid,
				Targets:     len(targets),
				Ports:       len(ports),
				Devices:     devices,
			}
			if err := report.WriteJSON(*reportPath, rep); err != nil {
				fmt.Fprintln(os.Stderr, "lantern: не удалось записать отчёт:", err)
			}
		}

		// Уведомление в шторку Android: одно сообщение со списком новичков.
		if notify && len(fresh) > 0 {
			lines := make([]string, 0, len(fresh))
			for _, d := range fresh {
				label := d.IP
				if d.Hostname != "" {
					label = d.Hostname + " (" + d.IP + ")"
				}
				if d.Vendor != "" {
					label += " · " + d.Vendor
				}
				lines = append(lines, label)
			}
			title := fmt.Sprintf("lantern: новых устройств — %d", len(fresh))
			if err := termux.Notify(title, strings.Join(lines, "\n")); err != nil {
				fmt.Fprintln(os.Stderr, "lantern: уведомление не отправлено:", err)
			}
		}
	}

	// --- Режим без TUI --------------------------------------------------------
	if *noTUI {
		runNoTUI(runScan, finish)
		return
	}

	// --- TUI-режим -------------------------------------------------------------
	cfg := tui.Config{
		SSID:    ssid,
		Iface:   iface,
		Subnet:  subnet,
		Targets: len(targets),
		Ports:   len(ports),
		Workers: *workers,
		Timeout: *timeout,
		RunScan: runScan,
		OnDone:  finish,
	}

	// WithAltScreen: TUI рисуется на «альтернативном экране»,
	// а после выхода возвращается обычный экран с логотипом.
	p := tea.NewProgram(tui.New(cfg), tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fatalf("ошибка TUI: %v", err)
	}

	fmt.Printf("История устройств сохранена в %s\n", *statePath)
}

// runNoTUI проводит скан без интерфейса и печатает ВСЕ найденные устройства в JSON.
func runNoTUI(runScan func(context.Context, chan<- model.Event), finish func(*model.Store)) {
	// signal.NotifyContext отменяет контекст при Ctrl+C: сканер корректно
	// завершит горутины, и мы успеем напечатать то, что уже нашли.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store := model.NewStore()
	events := make(chan model.Event, 512)

	go func() {
		defer close(events)
		runScan(ctx, events)
	}()

	for ev := range events {
		store.Apply(ev)
	}

	finish(store)
	devices := store.Sorted()
	if devices == nil {
		devices = []*model.Device{} // в JSON должен быть [] а не null
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(devices); err != nil {
		fatalf("не удалось вывести JSON: %v", err)
	}
}

// fatalf печатает сообщение об ошибке и завершает программу с кодом 1.
func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "lantern: "+format+"\n", args...)
	os.Exit(1)
}
