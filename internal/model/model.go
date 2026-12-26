// Пакет model содержит общие типы данных для всего приложения:
// события сканера, устройство в сети и «хранилище» устройств.
// Пакет намеренно не зависит от других внутренних пакетов,
// чтобы его могли использовать и сканер, и TUI, и отчёты.
package model

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

// EventKind — тип события, которое сканер отправляет наружу.
type EventKind int

const (
	// EventPortOpen — на хосте найден открытый TCP-порт.
	EventPortOpen EventKind = iota
	// EventPortInfo — получена дополнительная информация о порте
	// (баннер, TLS-сертификат, заголовок HTTP-страницы).
	EventPortInfo
	// EventHostInfo — имя устройства, полученное через mDNS, SSDP или NetBIOS.
	EventHostInfo
	// EventHostAlive — хост вообще отвечает в сети, даже если открытых портов
	// среди проверенных нет: ответил на ICMP-ping или прислал TCP RST.
	EventHostAlive
	// EventProgress — прогресс сканирования (сколько проверок выполнено).
	EventProgress
)

// Event — сообщение от сканера. Одно универсальное событие с полями
// для всех случаев — так проще передавать его по каналу и обрабатывать в TUI.
type Event struct {
	Kind EventKind

	IP   string
	MAC  string // MAC-адрес хоста из ARP-таблицы (если доступен)
	Port int

	Service string // имя службы по номеру порта (ssh, http, ...)

	Banner string // текстовый баннер / строка HTTP-ответа
	Title  string // <title> HTTP-страницы (может стать именем устройства)
	Cert   string // краткая информация о TLS-сертификате

	Name   string // имя устройства (mDNS/SSDP/NetBIOS)
	Model  string // модель устройства (SSDP modelName / mDNS TXT)
	Source string // откуда пришло имя: "mDNS", "SSDP" или "NetBIOS"

	Done  int // для EventProgress: сколько проверок завершено
	Total int // для EventProgress: сколько всего проверок
}

// Port — открытый порт устройства.
type Port struct {
	Number  int    `json:"port"`
	Service string `json:"service,omitempty"`
	Banner  string `json:"banner,omitempty"`
	Cert    string `json:"cert,omitempty"`
}

// Device — одно устройство в локальной сети.
type Device struct {
	IP         string `json:"ip"`
	MAC        string `json:"mac,omitempty"`
	Vendor     string `json:"vendor,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	NameSource string `json:"name_source,omitempty"` // mDNS / SSDP / NetBIOS / HTTP
	Model      string `json:"model,omitempty"`
	Type       string `json:"type,omitempty"` // эвристический тип устройства
	IsNew      bool   `json:"is_new,omitempty"`
	Alive      bool   `json:"alive"` // хост отвечает (есть открытый порт, ICMP, TCP RST или mDNS/SSDP/NetBIOS)
	Ports      []Port `json:"ports,omitempty"`
}

// Store — агрегатор событий: собирает из потока событий список устройств.
// Используется и в TUI, и в режиме без интерфейса.
// Важно: Store не потокобезопасен, его должен менять только один goroutine.
type Store struct {
	Devices     map[string]*Device // ключ — IP-адрес
	ProbesDone  int
	ProbesTotal int
}

// NewStore создаёт пустое хранилище устройств.
func NewStore() *Store {
	return &Store{Devices: make(map[string]*Device)}
}

// Reset очищает результаты (нужно для повторного скана по клавише r).
func (s *Store) Reset() {
	s.Devices = make(map[string]*Device)
	s.ProbesDone = 0
	s.ProbesTotal = 0
}

// Apply применяет одно событие к хранилищу. Это «редьюсер»:
// единственное место, где события превращаются в данные об устройствах.
func (s *Store) Apply(ev Event) {
	switch ev.Kind {
	case EventProgress:
		s.ProbesDone = ev.Done
		s.ProbesTotal = ev.Total

	case EventPortOpen:
		d := s.device(ev.IP)
		d.Alive = true
		if ev.MAC != "" {
			d.MAC = ev.MAC
		}
		// Порт мог прийти повторно (например, при пересечении диапазонов) — не дублируем.
		if findPort(d, ev.Port) == nil {
			d.Ports = append(d.Ports, Port{Number: ev.Port, Service: ev.Service})
		}

	case EventPortInfo:
		d := s.device(ev.IP)
		p := findPort(d, ev.Port)
		if p == nil {
			return
		}
		if ev.Banner != "" {
			p.Banner = ev.Banner
		}
		if ev.Cert != "" {
			p.Cert = ev.Cert
		}
		// Если у устройства ещё нет имени, а HTTP-страница вернула <title>,
		// используем его. Имя из mDNS/SSDP считается более надёжным и не перетирается.
		if ev.Title != "" && d.Hostname == "" {
			d.Hostname = ev.Title
			d.NameSource = "HTTP"
		}

	case EventHostAlive:
		// Хост ответил на ping или TCP RST, но открытых портов пока нет.
		d := s.device(ev.IP)
		d.Alive = true
		if ev.MAC != "" {
			d.MAC = ev.MAC
		}

	case EventHostInfo:
		d := s.device(ev.IP)
		// Раз про устройство кто-то рассказал (mDNS/SSDP/NetBIOS), оно точно в сети.
		d.Alive = true
		if ev.MAC != "" {
			d.MAC = ev.MAC
		}
		if d.Hostname == "" && ev.Name != "" {
			d.Hostname = ev.Name
			d.NameSource = ev.Source
		}
		if d.Model == "" && ev.Model != "" {
			d.Model = ev.Model
		}
	}
}

// device возвращает устройство по IP, создавая его при необходимости.
func (s *Store) device(ip string) *Device {
	d, ok := s.Devices[ip]
	if !ok {
		d = &Device{IP: ip}
		s.Devices[ip] = d
	}
	return d
}

// findPort ищет порт по номеру внутри устройства.
func findPort(d *Device, num int) *Port {
	for i := range d.Ports {
		if d.Ports[i].Number == num {
			return &d.Ports[i]
		}
	}
	return nil
}

// Sorted возвращает устройства, отсортированные по IP (числовой порядок).
func (s *Store) Sorted() []*Device {
	out := make([]*Device, 0, len(s.Devices))
	for _, d := range s.Devices {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		return ipLess(out[i].IP, out[j].IP)
	})
	return out
}

// ipLess сравнивает два IPv4-адреса как числа, а не как строки:
// иначе 192.168.1.10 оказался бы «меньше» 192.168.1.2.
func ipLess(a, b string) bool {
	ia := net.ParseIP(a).To4()
	ib := net.ParseIP(b).To4()
	if ia == nil || ib == nil {
		return a < b
	}
	return bytesToUint32(ia) < bytesToUint32(ib)
}

func bytesToUint32(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

// PortNumbers возвращает отсортированный список номеров открытых портов.
func (d *Device) PortNumbers() []int {
	nums := make([]int, 0, len(d.Ports))
	for _, p := range d.Ports {
		nums = append(nums, p.Number)
	}
	sort.Ints(nums)
	return nums
}

// PortsString — компактная строка вида "22,80,443" для таблицы.
func (d *Device) PortsString() string {
	nums := d.PortNumbers()
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ",")
}

// SortPorts упорядочивает порты устройства по номеру.
func (d *Device) SortPorts() {
	sort.Slice(d.Ports, func(i, j int) bool { return d.Ports[i].Number < d.Ports[j].Number })
}
