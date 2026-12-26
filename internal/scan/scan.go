package scan

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"

	"lantern/internal/discovery"
	"lantern/internal/model"
)

// Options — настройки одного запуска сканирования.
type Options struct {
	Targets       []string      // список IP-адресов для проверки
	Ports         []int         // список портов
	Workers       int           // сколько TCP-проверок выполняется одновременно
	Timeout       time.Duration // таймаут одной TCP-проверки
	BannerTimeout time.Duration // таймаут получения баннера / HTTP / TLS
	GrabBanners   bool          // собирать ли баннеры и TLS-информацию
	Discovery     bool          // запускать ли mDNS/SSDP/NetBIOS-разведку
	Ping          bool          // пинговать ли цели по ICMP (живые хосты без портов)
}

// Scanner выполняет один проход сканирования.
type Scanner struct {
	opts Options
	out  chan<- model.Event

	probesDone atomic.Int64      // счётчик завершённых проверок (атомарный — пишут много горутин)
	arp        map[string]string // IP → MAC из таблицы ARP (может быть пустой)
	alive      sync.Map          // IP → struct{}: чтобы не слать EventHostAlive дважды
}

// New создаёт сканер. События уходят в канал out; закрывать его должен
// тот, кто владеет каналом (см. RunScan в main).
func New(opts Options, out chan<- model.Event) *Scanner {
	return &Scanner{opts: opts, out: out}
}

// emit отправляет событие в канал, но не «зависает» навсегда:
// если пользователь нажал q и контекст отменён, горутина выходит.
func (s *Scanner) emit(ctx context.Context, ev model.Event) {
	select {
	case s.out <- ev:
	case <-ctx.Done():
	}
}

// markAlive сообщает TUI, что хост в сети, ровно один раз за скан.
// Вызывается из разных горутин (ping-разведка и TCP-пробы), поэтому sync.Map.
func (s *Scanner) markAlive(ctx context.Context, ip string) {
	if _, loaded := s.alive.LoadOrStore(ip, struct{}{}); loaded {
		return
	}
	s.emit(ctx, model.Event{
		Kind: model.EventHostAlive,
		IP:   ip,
		MAC:  s.arp[ip],
	})
}

// Run запускает полное сканирование и блокируется до его завершения.
// Канал out Scanner НЕ закрывает — это ответственность вызывающего кода.
func (s *Scanner) Run(ctx context.Context) {
	// Значения по умолчанию — чтобы сканер можно было запустить «как есть».
	if s.opts.Workers <= 0 {
		s.opts.Workers = 96
	}
	if s.opts.Timeout <= 0 {
		s.opts.Timeout = 500 * time.Millisecond
	}
	if s.opts.BannerTimeout <= 0 {
		s.opts.BannerTimeout = 1500 * time.Millisecond
	}

	// ARP-таблица читается один раз до скана: MAC-адреса активных хостов
	// уже лежат в кэше ядра, а во время скана таблица может меняться.
	s.arp = LoadARP()

	total := len(s.opts.Targets) * len(s.opts.Ports)
	s.emit(ctx, model.Event{Kind: model.EventProgress, Done: 0, Total: total})

	// Тикер прогресса: раз в 150 мс отправляет в TUI текущее значение счётчика.
	// WaitGroup нужен, чтобы тикер гарантированно завершился до выхода из Run
	// (иначе после закрытия канала возможна паника «send on closed channel»).
	stopTicker := make(chan struct{})
	var tickerWG sync.WaitGroup
	tickerWG.Add(1)
	go func() {
		defer tickerWG.Done()
		s.progressLoop(ctx, total, stopTicker)
	}()

	// mDNS/SSDP/NetBIOS-разведка идёт параллельно с TCP-сканом в отдельной
	// горутине, чтобы не занимать слоты воркеров и не ждать своей очереди.
	var discWG sync.WaitGroup
	if s.opts.Discovery {
		discWG.Add(1)
		go func() {
			defer discWG.Done()
			for _, info := range discovery.Run(ctx, s.opts.Targets) {
				mac := s.arp[info.IP]
				s.emit(ctx, model.Event{
					Kind:   model.EventHostInfo,
					IP:     info.IP,
					MAC:    mac,
					Name:   info.Name,
					Model:  info.Model,
					Source: info.Source,
				})
			}
		}()
	}

	// ICMP-ping-разведка: находит хосты, у которых нет открытых портов
	// (ноутбук с фаерволом, телефон, принтер в спящем режиме и т.п.).
	// Идёт параллельно TCP-скану и тоже не занимает его воркеры.
	var pingWG sync.WaitGroup
	if s.opts.Ping {
		pingWG.Add(1)
		go func() {
			defer pingWG.Done()
			// 800 мс — компромисс: в домашнем Wi-Fi ответ приходит за единицы
			// миллисекунд, а ждать молчащие адреса дольше не имеет смысла.
			for _, ip := range pingSweep(ctx, s.opts.Targets, 800*time.Millisecond) {
				s.markAlive(ctx, ip)
			}
		}()
	}

	// errgroup с ограничением SetLimit — это классический пул воркеров:
	// горутин создаётся много (по одной на пару «IP:порт»), но одновременно
	// выполняются не больше Workers штук.
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(s.opts.Workers)

	for _, ip := range s.opts.Targets {
		for _, port := range s.opts.Ports {
			// Захватываем переменные цикла в локальные копии
			// (в старых версиях Go это была классическая ловушка замыканий).
			ip, port := ip, port
			g.Go(func() error {
				s.probe(gctx, ip, port)
				return nil // «порт закрыт» — не ошибка, поэтому всегда nil
			})
		}
	}

	g.Wait()
	discWG.Wait()
	pingWG.Wait()

	close(stopTicker)
	tickerWG.Wait()

	// Финальное событие прогресса — сразу 100%.
	if ctx.Err() == nil {
		s.emit(ctx, model.Event{Kind: model.EventProgress, Done: total, Total: total})
	}
}

// progressLoop — горутина, которая периодически публикует прогресс.
func (s *Scanner) progressLoop(ctx context.Context, total int, stop <-chan struct{}) {
	t := time.NewTicker(150 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-t.C:
			s.emit(ctx, model.Event{
				Kind:  model.EventProgress,
				Done:  int(s.probesDone.Load()),
				Total: total,
			})
		}
	}
}

// probe проверяет одну пару «IP:порт».
// Вся магия с конкурентностью — снаружи, здесь простой последовательный код.
func (s *Scanner) probe(ctx context.Context, ip string, port int) {
	// defer выполнится при любом исходе — счётчик прогресса всегда увеличится.
	defer s.probesDone.Add(1)

	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	d := net.Dialer{Timeout: s.opts.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		// «Connection refused» (TCP RST) — это тоже полезный сигнал: порт
		// закрыт, но хост жив и ответил. Так находятся Linux/macOS/Android
		// без фаервола, который молча дропает пакеты. Windows-фаервол обычно
		// дропает SYN, и такой хост ловит уже ICMP-ping или NetBIOS-опрос.
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
			s.markAlive(ctx, ip)
		}
		return
	}
	conn.Close() // для TCP-connect скана достаточно самого факта соединения

	// Сообщаем об открытом порте сразу — устройство появляется в TUI, не дожидаясь баннера.
	s.emit(ctx, model.Event{
		Kind:    model.EventPortOpen,
		IP:      ip,
		MAC:     s.arp[ip],
		Port:    port,
		Service: ServiceName(port),
	})

	if !s.opts.GrabBanners || ctx.Err() != nil {
		return
	}

	// Баннеры, HTTP и TLS собираются уже после того, как порт найден.
	// Это чуть дольше, но открытых портов мало, так что на общую скорость не влияет.
	info := grabPort(ctx, ip, port, s.opts.BannerTimeout)
	if info.empty() {
		return
	}
	s.emit(ctx, model.Event{
		Kind:   model.EventPortInfo,
		IP:     ip,
		Port:   port,
		Banner: info.Banner,
		Cert:   info.Cert,
		Title:  info.Title,
	})
}
