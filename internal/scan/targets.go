package scan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// DefaultPorts — курируемый список портов, которые чаще всего встречаются
// на домашних устройствах: роутеры, камеры, принтеры, NAS, IoT, ПК.
var DefaultPorts = []int{
	21, 22, 23, 53, 80, 81, 135, 139, 443, 445, 554, 631, // базовые сервисы + Windows RPC/NetBIOS
	1883, 3389, 5000, 5357, 7547, 8000, 8080, 8443, 8888, 9100, 32400, // IoT / панели / медиа / WSD
}

// serviceNames — «человеческие» имена служб по номерам портов.
// Используется только для отображения, поэтому список короткий.
var serviceNames = map[int]string{
	21:    "ftp",
	22:    "ssh",
	23:    "telnet",
	25:    "smtp",
	53:    "dns",
	80:    "http",
	81:    "http-alt",
	110:   "pop3",
	135:   "msrpc",
	139:   "netbios",
	143:   "imap",
	443:   "https",
	445:   "smb",
	515:   "lpd",
	548:   "afp",
	554:   "rtsp",
	631:   "ipp",
	1883:  "mqtt",
	1900:  "ssdp",
	3389:  "rdp",
	5000:  "upnp/http",
	7547:  "tr-069",
	8000:  "http-alt",
	8008:  "http",
	8009:  "cast",
	8080:  "http-alt",
	8443:  "https-alt",
	8883:  "mqtts",
	8888:  "http-alt",
	5357:  "wsd",
	9000:  "http-alt",
	9100:  "jetdirect",
	32400: "plex",
}

// ServiceName возвращает имя службы для порта или "?" для неизвестных.
func ServiceName(port int) string {
	if name, ok := serviceNames[port]; ok {
		return name
	}
	return "?"
}

// ParsePorts разбирает список портов из флага -ports ("22,80,443").
func ParsePorts(spec string) ([]int, error) {
	var ports []int
	seen := make(map[int]bool)
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("некорректный порт %q (нужно число 1..65535)", part)
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return nil, errors.New("пустой список портов")
	}
	return ports, nil
}

// ParseTargets разбирает строку из флага -targets: список IP и/или CIDR через запятую.
// Примеры: "192.168.1.1", "192.168.1.0/24,10.0.0.5".
func ParseTargets(spec string) ([]string, error) {
	const maxTargets = 1024 // защита от случайного -targets 10.0.0.0/8

	seen := make(map[string]bool)
	var out []string
	add := func(ip string) {
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		out = append(out, ip)
	}

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			// Одиночный IP-адрес.
			ip := net.ParseIP(part)
			if ip == nil || ip.To4() == nil {
				return nil, fmt.Errorf("некорректный IPv4-адрес %q", part)
			}
			add(ip.To4().String())
			continue
		}

		// CIDR-сеть: перебираем все адреса внутри неё.
		ip, ipnet, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("некорректная сеть %q: %w", part, err)
		}
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("%q: поддерживается только IPv4", part)
		}
		ones, bits := ipnet.Mask.Size()
		if bits != 32 {
			return nil, fmt.Errorf("%q: поддерживается только IPv4", part)
		}
		start := binary.BigEndian.Uint32(ip4.Mask(ipnet.Mask))
		count := uint32(1) << uint(32-ones)
		first, last := start, start+count-1
		// Для сетей /30 и крупнее исключаем адрес сети и широковещательный адрес:
		// это не хосты, их бессмысленно сканировать.
		if ones <= 30 {
			first++
			last--
		}
		for v := first; v <= last; v++ {
			if len(out) >= maxTargets {
				return nil, fmt.Errorf("слишком много адресов (лимит %d) — укажите сеть поменьше", maxTargets)
			}
			b := make(net.IP, 4)
			binary.BigEndian.PutUint32(b, v)
			add(b.String())
			if v == math.MaxUint32 {
				break // защита от переполнения счётчика
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("пустой список целей")
	}
	return out, nil
}

// LocalTargets определяет адреса для сканирования по сетевым интерфейсам телефона.
// Возвращает список IP (своя машина исключена), имя интерфейса и подсеть для заголовка TUI.
//
// hintIP — необязательная подсказка: IP из Termux:API (termux-wifi-connectioninfo),
// которую main получает при чтении имени Wi-Fi. На Android 11+ обычный способ
// (net.Interfaces → netlink) запрещён SELinux, поэтому подсказка становится
// основным запасным путём. Можно передать nil.
func LocalTargets(hintIP net.IP) (ips []string, iface, subnet string, err error) {
	ips, iface, subnet, netErr := localTargetsFromInterfaces()
	if netErr == nil {
		return ips, iface, subnet, nil
	}

	// --- Запасные пути для Termux / Android 11+ -----------------------------
	// Здесь netlink уже недоступен («route ip+net: netlinkrib: permission denied»),
	// поэтому узнаём свой IP другими способами. Маска сети в этих случаях
	// неизвестна — считаем её /24, как и в основном пути.

	// 1) IP из termux-wifi-connectioninfo (Termux:API) — самый надёжный путь.
	if ip4 := usablePrivateIPv4(hintIP); ip4 != nil {
		return targetsFromIPv4(ip4, "wlan0")
	}

	// 2) Свойство Android getprop (на старых версиях ещё заполняется DHCP-клиентом).
	if ip4 := localIPFromGetprop(); ip4 != nil {
		return targetsFromIPv4(ip4, "wlan0")
	}

	// 3) UDP-«подключение» к внешнему адресу: пакеты не отправляются,
	//    но ядро выбирает исходящий интерфейс, и getsockname отдаёт наш IP.
	if ip4 := localIPFromUDP(); ip4 != nil {
		return targetsFromIPv4(ip4, "wlan0")
	}

	return nil, "", "", fmt.Errorf("%w; запасные способы (Termux:API, getprop, UDP) тоже не дали IP", netErr)
}

// localTargetsFromInterfaces — обычный путь через net.Interfaces (Linux/ПК,
// Android до 11): выбираем поднятый приватный IPv4-интерфейс и сканируем /24.
func localTargetsFromInterfaces() (ips []string, iface, subnet string, err error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, "", "", err
	}

	type candidate struct {
		name   string
		ip     net.IP
		subnet string
	}
	var wifi, other *candidate

	for _, ifc := range ifaces {
		// Берём только поднятые интерфейсы, исключая loopback.
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil || !ip4.IsPrivate() {
				continue
			}
			// 169.254.0.0/16 (link-local) — там нет полезных устройств.
			if ip4[0] == 169 && ip4[1] == 254 {
				continue
			}
			c := &candidate{name: ifc.Name, ip: ip4, subnet: ipnet.String()}
			// На телефоне Wi-Fi-интерфейсы называются wlan*/swlan*, точка доступа — ap*.
			// Мобильный интернет (rmnet*, ccmni*) намеренно относим к «other»:
			// сканировать сеть оператора не нужно и неинтересно.
			switch {
			case strings.HasPrefix(ifc.Name, "wlan"), strings.HasPrefix(ifc.Name, "swlan"), strings.HasPrefix(ifc.Name, "ap"):
				if wifi == nil {
					wifi = c
				}
			default:
				if other == nil {
					other = c
				}
			}
		}
	}

	chosen := wifi
	if chosen == nil {
		chosen = other // запасной вариант — например, eth0 в эмуляторе/на ПК
	}
	if chosen == nil {
		return nil, "", "", errors.New("не найден приватный IPv4-интерфейс (Wi-Fi выключен?)")
	}

	// Сканируем только /24 вокруг своего адреса, даже если маска сети шире (/16):
	// полный /16 — это 65 534 адреса, на телефоне это слишком долго.
	ips, _, subnet = targets24(chosen.ip)
	return ips, chosen.name, fmt.Sprintf("%s (%s)", subnet, chosen.subnet), nil
}

// usablePrivateIPv4 отбирает адрес, который имеет смысл сканировать:
// только приватный IPv4 (10/8, 172.16/12, 192.168/16), не loopback,
// не link-local (169.254/16) и не 0.0.0.0. Иначе возвращает nil.
func usablePrivateIPv4(ip net.IP) net.IP {
	ip4 := ip.To4()
	if ip4 == nil || !ip4.IsPrivate() || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
		return nil
	}
	return ip4
}

// targetsFromIPv4 строит список из 253 адресов /24 вокруг своего IP (сам IP исключён).
// subnetLabel — строка вида "192.168.1.5/24" для заголовка TUI; маска предполагается /24.
func targetsFromIPv4(ip4 net.IP, iface string) ([]string, string, string, error) {
	ips, subnet, short := targets24(ip4)
	return ips, iface, fmt.Sprintf("%s (%s)", subnet, short), nil
}

// targets24 — общий код для обоих путей: перечисляет хосты 1..254 в /24,
// в котором находится ip4, пропуская сам ip4. Возвращает список, сеть
// ("192.168.1.0/24") и компактную запись своего адреса ("192.168.1.5/24").
func targets24(ip4 net.IP) (ips []string, net24, short string) {
	mask := net.CIDRMask(24, 32)
	network := &net.IPNet{IP: ip4.Mask(mask), Mask: mask}
	ips = make([]string, 0, 253)
	for i := 1; i <= 254; i++ {
		ip := make(net.IP, 4)
		copy(ip, network.IP.To4())
		ip[3] = byte(i)
		if ip.Equal(ip4) {
			continue // себя не сканируем
		}
		ips = append(ips, ip.String())
	}
	return ips, network.String(), fmt.Sprintf("%s/24", ip4.To4().String())
}

// localIPFromGetprop спрашивает у Android свой Wi-Fi IP через getprop.
// На Android 10+ свойство часто пустое или скрыто — тогда вернём nil.
func localIPFromGetprop() net.IP {
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "getprop", "dhcp.wlan0.ipaddress").Output()
	if err != nil {
		return nil
	}
	return usablePrivateIPv4(net.ParseIP(strings.TrimSpace(string(out))))
}

// localIPFromUDP определяет свой исходящий IP без netlink: UDP-сокет
// «подключается» к внешнему адресу (connect для UDP не шлёт пакетов),
// после чего LocalAddr() возвращает адрес, выбранный ядром для маршрута.
func localIPFromUDP() net.IP {
	conn, err := net.DialTimeout("udp4", "8.8.8.8:53", 700*time.Millisecond)
	if err != nil {
		return nil
	}
	defer conn.Close()
	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	return usablePrivateIPv4(udpAddr.IP)
}

// LoadARP читает таблицу ARP, чтобы сопоставить IP и MAC-адреса.
// На обычном Linux это /proc/net/arp. В Termux доступ к файлу может быть
// ограничен — тогда пробуем команду `ip neigh`. Если не вышло ничего,
// возвращаем пустую карту: сканер прекрасно работает и без MAC.
func LoadARP() map[string]string {
	arp := make(map[string]string)

	// 1) /proc/net/arp — формат: IP type flags HW-address mask device
	if data, err := os.ReadFile("/proc/net/arp"); err == nil {
		for i, line := range strings.Split(string(data), "\n") {
			if i == 0 { // первая строка — заголовок
				continue
			}
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			ip, mac, flags := f[0], strings.ToUpper(f[3]), f[2]
			// flags 0x0 — неполная запись, MAC из нулей — тоже пустышка.
			if flags == "0x0" || len(mac) != 17 || mac == "00:00:00:00:00:00" {
				continue
			}
			if net.ParseIP(ip) == nil {
				continue
			}
			arp[ip] = mac
		}
	}

	// 2) Запасной вариант — `ip neigh show` (строки вида
	// "192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE").
	if len(arp) == 0 {
		if out, err := exec.Command("ip", "neigh", "show").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				f := strings.Fields(line)
				if len(f) < 3 || net.ParseIP(f[0]) == nil {
					continue
				}
				for i := 0; i+1 < len(f); i++ {
					if f[i] == "lladdr" {
						mac := strings.ToUpper(f[i+1])
						if len(mac) == 17 {
							arp[f[0]] = mac
						}
						break
					}
				}
			}
		}
	}
	return arp
}
