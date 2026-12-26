// Пакет discovery ищет устройства и их имена через протоколы обнаружения:
// mDNS (Bonjour/Avahi — его используют Apple, Google Cast, принтеры, NAS),
// SSDP (UPnP — умные телевизоры, роутеры, медиаплееры) и NetBIOS (NBNS —
// имена Windows/Samba-компьютеров).
//
// Все протоколы работают поверх UDP и не требуют root.
// Если Android режет multicast или фаервол хоста молчит, функции просто
// вернут пустой список — это не ошибка, сканер продолжит работать.
package discovery

import (
	"context"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	mdnsGroup = "224.0.0.251:5353"
	mdnsWait  = 1500 * time.Millisecond

	ssdpGroup = "239.255.255.250:1900"
	ssdpWait  = 1800 * time.Millisecond
)

// Info — найденное имя устройства (результат mDNS или SSDP).
type Info struct {
	IP     string
	Name   string
	Model  string
	Source string // "mDNS" или "SSDP"
}

// mdnsServices — типы сервисов, которые чаще всего анонсируют домашние
// устройства. Список можно дополнять: каждый тип — это один PTR-запрос.
var mdnsServices = []string{
	"_http._tcp.local.",
	"_https._tcp.local.",
	"_ssh._tcp.local.",
	"_sftp-ssh._tcp.local.",
	"_smb._tcp.local.",
	"_workstation._tcp.local.",
	"_ipp._tcp.local.",
	"_printer._tcp.local.",
	"_airplay._tcp.local.",
	"_raop._tcp.local.",
	"_googlecast._tcp.local.",
	"_spotify-connect._tcp.local.",
	"_hap._tcp.local.",
	"_androidtvremote2._tcp.local.",
	"_amzn-wplay._tcp.local.",
	"_sonos._tcp.local.",
	"_companion-link._tcp.local.",
	"_adb._tcp.local.",
	"_daap._tcp.local.",
	"_ftp._tcp.local.",
}

// sourceRank задаёт приоритет источника имени при слиянии:
// mDNS даёт человеческие имена («Living Room TV»), NetBIOS — имя компьютера
// (DESKTOP-XXX), SSDP чаще отдаёт обобщённое имя или модель.
func sourceRank(source string) int {
	switch source {
	case "mDNS":
		return 3
	case "NetBIOS":
		return 2
	case "SSDP":
		return 1
	default:
		return 0
	}
}

// Run запускает mDNS-, SSDP- и NetBIOS-разведку параллельно и возвращает
// объединённый результат. Общее время — примерно max(таймаутов),
// а не их сумма. targets нужны для NetBIOS: опрос идёт unicast'ом по каждому IP.
func Run(ctx context.Context, targets []string) []Info {
	ch := make(chan []Info, 3)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); ch <- runMDNS(ctx) }()
	go func() { defer wg.Done(); ch <- runSSDP(ctx) }()
	go func() { defer wg.Done(); ch <- runNBNS(ctx, targets) }()
	wg.Wait()
	close(ch)

	// Объединяем по IP. Если про один IP узнали несколько протоколов,
	// имя берём из более приоритетного источника, а модель — из любого,
	// где она есть.
	merged := make(map[string]Info)
	var order []string
	for res := range ch {
		for _, info := range res {
			prev, ok := merged[info.IP]
			if !ok {
				merged[info.IP] = info
				order = append(order, info.IP)
				continue
			}
			// Модель не теряем: если у нового источника её нет — берём старую.
			if info.Model == "" {
				info.Model = prev.Model
			}
			if info.Name == "" {
				info.Name = prev.Name
				info.Source = prev.Source
			}
			if sourceRank(prev.Source) > sourceRank(info.Source) && prev.Name != "" {
				info.Name = prev.Name
				info.Source = prev.Source
			}
			merged[info.IP] = info
		}
	}

	out := make([]Info, 0, len(merged))
	for _, ip := range order {
		info := merged[ip]
		if info.Name == "" {
			info.Name = info.Model
		}
		if info.Name == "" && info.Model == "" {
			continue // совсем пустая запись — не нужна
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// ---------------------------------------------------------------------------
// mDNS
// ---------------------------------------------------------------------------

// mdnsRecords — накопленные DNS-записи из всех полученных ответов.
// Ответы mDNS приходят по частям, поэтому записи собираем в общую копилку
// и только в конце «склеиваем» PTR → SRV → A.
type mdnsRecords struct {
	ptr map[string][]string // тип сервиса → список instance-имён
	srv map[string]*dns.SRV // instance → SRV (хост и порт)
	a   map[string]string   // хост → IPv4
	txt map[string][]string // instance → TXT-строки
}

func newMDNSRecords() *mdnsRecords {
	return &mdnsRecords{
		ptr: make(map[string][]string),
		srv: make(map[string]*dns.SRV),
		a:   make(map[string]string),
		txt: make(map[string][]string),
	}
}

// add раскладывает ресурсные записи из одного ответа по копилке.
// Ключи приводим к нижнему регистру: DNS-имена регистронезависимы.
func (r *mdnsRecords) add(records []dns.RR) {
	for _, rr := range records {
		name := strings.ToLower(rr.Header().Name)
		switch v := rr.(type) {
		case *dns.PTR:
			r.ptr[name] = append(r.ptr[name], v.Ptr)
		case *dns.SRV:
			r.srv[name] = v
		case *dns.A:
			r.a[name] = v.A.String()
		case *dns.TXT:
			r.txt[name] = append(r.txt[name], v.Txt...)
		}
	}
}

// infos превращает накопленные записи в список найденных устройств.
func (r *mdnsRecords) infos() []Info {
	seen := make(map[string]bool) // instance-имя → уже обработано
	var out []Info

	for _, instances := range r.ptr {
		for _, inst := range instances {
			key := strings.ToLower(inst)
			if seen[key] {
				continue
			}
			seen[key] = true

			srv, ok := r.srv[key]
			if !ok {
				continue // нет SRV — не знаем, на каком хосте искать IP
			}
			ip, ok := r.a[strings.ToLower(srv.Target)]
			if !ok {
				continue // нет A-записи для целевого хоста (бывает у Apple)
			}

			info := Info{IP: ip, Name: prettyInstance(inst), Source: "mDNS"}
			// В TXT-записях устройства часто пишут человеческое имя и модель.
			for _, kv := range r.txt[key] {
				k, v, ok := strings.Cut(kv, "=")
				if !ok || v == "" {
					continue
				}
				switch strings.ToLower(k) {
				case "fn":
					info.Name = v
				case "md", "model":
					info.Model = v
				}
			}
			info.Name = cleanText(info.Name)
			info.Model = cleanText(info.Model)
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// prettyInstance превращает instance-имя mDNS в человекочитаемое:
// "Living Room TV._airplay._tcp.local." → "Living Room TV".
func prettyInstance(inst string) string {
	if i := strings.Index(inst, "._"); i > 0 {
		return inst[:i]
	}
	return strings.TrimSuffix(inst, ".")
}

// runMDNS отправляет PTR-запросы по списку сервисов и собирает ответы.
func runMDNS(ctx context.Context) []Info {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil
	}
	defer conn.Close()

	// Закрываем сокет при отмене контекста (пользователь нажал q),
	// чтобы ReadFromUDP не ждал дедлайн впустую.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	group := &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353}
	for _, svc := range mdnsServices {
		m := new(dns.Msg)
		m.SetQuestion(svc, dns.TypePTR)
		m.RecursionDesired = false
		// QU-бит (0x8000 в QCLASS) просит ответить unicast'ом на наш
		// эфемерный порт. Так отвечает большинство устройств, и нам
		// не нужно подписываться на multicast-группу для приёма.
		m.Question[0].Qclass |= 0x8000

		buf, err := m.Pack()
		if err != nil {
			continue
		}
		conn.WriteToUDP(buf, group) // ошибки отправки игнорируем: не все интерфейсы умеют multicast
	}

	records := newMDNSRecords()
	deadline := time.Now().Add(mdnsWait)
	buf := make([]byte, 9000) // mDNS-ответы бывают большими — берём с запасом
	for {
		conn.SetReadDeadline(deadline)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			break // таймаут или сокет закрыт — сбор завершён
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(buf[:n]); err != nil {
			continue // битый пакет — пропускаем
		}
		records.add(msg.Answer)
		records.add(msg.Extra)
	}
	return records.infos()
}

// ---------------------------------------------------------------------------
// SSDP (UPnP)
// ---------------------------------------------------------------------------

// ssdpHeaders — заголовки одного SSDP-ответа.
type ssdpHeaders struct {
	server   string
	location string
}

var (
	reFriendlyName = regexp.MustCompile(`(?is)<friendlyName>(.*?)</friendlyName>`)
	reModelName    = regexp.MustCompile(`(?is)<modelName>(.*?)</modelName>`)
	reManufacturer = regexp.MustCompile(`(?is)<manufacturer>(.*?)</manufacturer>`)
)

// runSSDP рассылает M-SEARCH и разбирает ответы устройств.
func runSSDP(ctx context.Context) []Info {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	// M-SEARCH-запрос по спецификации UPnP. "\r\n\r\n" в конце обязательно.
	search := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: ssdp:all\r\n\r\n"
	group := &net.UDPAddr{IP: net.ParseIP("239.255.255.250"), Port: 1900}
	if _, err := conn.WriteToUDP([]byte(search), group); err != nil {
		return nil // multicast недоступен — тихо выходим
	}

	// От одного устройства приходит несколько ответов (по одному на каждый
	// сервис), поэтому храним по одному представителю на IP.
	byIP := make(map[string]ssdpHeaders)
	deadline := time.Now().Add(ssdpWait)
	buf := make([]byte, 4096)
	for {
		conn.SetReadDeadline(deadline)
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		headers := parseHeaders(string(buf[:n]))
		ip := src.IP.String()
		h := byIP[ip]
		if headers["server"] != "" {
			h.server = headers["server"]
		}
		if headers["location"] != "" && h.location == "" {
			h.location = headers["location"]
		}
		byIP[ip] = h
	}

	// По LOCATION скачиваем XML-описание устройства (параллельно, с таймаутом),
	// чтобы достать friendlyName и modelName.
	client := &http.Client{Timeout: 800 * time.Millisecond}
	list := make([]string, 0, len(byIP))
	for ip := range byIP {
		list = append(list, ip)
	}
	sort.Strings(list)

	out := make([]Info, len(list))
	var wg sync.WaitGroup
	for i, ip := range list {
		wg.Add(1)
		go func(i int, ip string, h ssdpHeaders) {
			defer wg.Done()
			name, model := fetchDescription(ctx, client, h.location)
			if name == "" {
				// XML не скачался — используем заголовок SERVER как имя.
				name = cleanText(h.server)
			}
			out[i] = Info{IP: ip, Name: name, Model: model, Source: "SSDP"}
		}(i, ip, byIP[ip])
	}
	wg.Wait()
	return out
}

// parseHeaders разбирает HTTP-подобный ответ/запрос в карту заголовков
// (ключи в нижнем регистре).
func parseHeaders(raw string) map[string]string {
	h := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		h[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return h
}

// fetchDescription скачивает XML-описание UPnP-устройства и достаёт из него
// имя и модель. Любые ошибки — не проблема, просто вернутся пустые строки.
func fetchDescription(ctx context.Context, client *http.Client, location string) (name, model string) {
	if location == "" {
		return "", ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return "", ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if m := reFriendlyName.FindSubmatch(body); len(m) == 2 {
		name = cleanText(string(m[1]))
	}
	if m := reModelName.FindSubmatch(body); len(m) == 2 {
		model = cleanText(string(m[1]))
	}
	if name == "" {
		if m := reManufacturer.FindSubmatch(body); len(m) == 2 {
			name = cleanText(string(m[1]))
		}
	}
	return name, model
}

// cleanText раскодирует HTML-сущности, схлопывает пробелы и ограничивает длину.
func cleanText(s string) string {
	s = html.UnescapeString(s)
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > 80 {
		s = string(r[:79]) + "…"
	}
	return s
}
