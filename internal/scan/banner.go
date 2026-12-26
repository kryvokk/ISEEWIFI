package scan

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Множества портов, для которых мы знаем, как получить информацию.
var (
	// На этих портах почти всегда HTTP — сразу шлём GET-запрос.
	httpPorts = map[int]bool{
		80: true, 81: true, 5000: true, 5357: true, 8000: true, 8080: true,
		8888: true, 9000: true, 32400: true,
	}
	// На этих портах сначала TLS-рукопожатие (получаем сертификат),
	// а потом уже HTTP поверх шифрованного соединения.
	tlsPorts = map[int]bool{443: true, 8443: true}
	// Порты, на которых точно не стоит пробовать HTTP после пустого баннера:
	// это экономит время (иначе каждый открытый SSH/MQTT-порт ждал бы два таймаута).
	skipHTTPFallback = map[int]bool{
		21: true, 22: true, 23: true, 25: true, 53: true, 110: true, 135: true,
		139: true, 143: true, 445: true, 554: true, 631: true, 1883: true, 3389: true,
		7547: true, 9100: true,
	}
)

// portInfo — то, что удалось узнать об открытом порте.
type portInfo struct {
	Banner string // краткое описание: баннер, строка HTTP-ответа и т.п.
	Cert   string // информация о TLS-сертификате
	Title  string // <title> HTTP-страницы
}

func (p portInfo) empty() bool {
	return p.Banner == "" && p.Cert == "" && p.Title == ""
}

// grabPort собирает максимум информации об открытом порте,
// выбирая стратегию по номеру порта.
func grabPort(ctx context.Context, ip string, port int, timeout time.Duration) portInfo {
	host := net.JoinHostPort(ip, strconv.Itoa(port))
	switch {
	case tlsPorts[port]:
		return grabTLS(host, timeout)
	case httpPorts[port]:
		if p := grabHTTP(ctx, host, timeout); !p.empty() {
			return p
		}
		// Не все «http-порты» на самом деле говорят по HTTP (например, 5000 бывает UPnP) —
		// пробуем прочитать сырой баннер.
		return grabRaw(host, timeout)
	default:
		// Сначала читаем сырой баннер (SSH, Telnet, RTSP и т.п.).
		if p := grabRaw(host, timeout); !p.empty() {
			return p
		}
		// Если тишина и порт не из «точно не HTTP» — пробуем HTTP:
		// камеры и IoT часто вешают веб-морду на нестандартных портах.
		if skipHTTPFallback[port] {
			return portInfo{}
		}
		return grabHTTP(ctx, host, timeout)
	}
}

// grabRaw читает «приветствие» сервиса: SSH-баннер, RTSP-ответ и т.п.
// Сервер сам присылает эти байты сразу после установки соединения.
func grabRaw(host string, timeout time.Duration) portInfo {
	conn, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return portInfo{}
	}
	defer conn.Close()

	// Ждём данные не дольше timeout: если сервер молчит — значит баннера нет.
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf) // ошибка таймаута ожидаема — не считаем её проблемой
	if n == 0 {
		return portInfo{}
	}
	text := sanitizeText(buf[:n])
	if text == "" {
		return portInfo{}
	}
	return portInfo{Banner: truncate(text, 140)}
}

// titleRe — регулярное выражение для вытаскивания <title> из HTML.
// (?is) — регистронезависимость (i) и режим «. соответствует переводу строки» (s).
var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// grabHTTP отправляет GET-запрос и достаёт статус, заголовок Server и <title>.
func grabHTTP(ctx context.Context, host string, timeout time.Duration) portInfo {
	client := &http.Client{
		Timeout: timeout,
		// Не ходим по редиректам: нас интересует сам хост, а не куда он перенаправляет.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			// Сертификаты у роутеров и камер самоподписанные, а цель — разведка, не защита.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext:     (&net.Dialer{Timeout: timeout}).DialContext,
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", nil)
	if err != nil {
		return portInfo{}
	}
	req.Header.Set("User-Agent", "lantern/0.1 (termux; local recon)")

	resp, err := client.Do(req)
	if err != nil {
		return portInfo{}
	}
	defer resp.Body.Close()

	// Читаем не больше 32 КБ: <title> всегда в начале страницы.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	title := extractTitle(body)
	server := sanitizeText([]byte(resp.Header.Get("Server")))

	banner := fmt.Sprintf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	if server != "" {
		banner += " · " + server
	}
	if title != "" {
		banner += " · «" + title + "»"
	}
	return portInfo{Banner: truncate(banner, 160), Title: title}
}

// grabTLS выполняет TLS-рукопожатие, вытаскивает данные сертификата,
// а затем пробует получить HTTP-ответ уже через шифрованное соединение.
func grabTLS(host string, timeout time.Duration) portInfo {
	// InsecureSkipVerify: нам не нужна проверка доверия — мы лишь смотрим сертификат.
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", host, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return portInfo{}
	}
	defer conn.Close()

	var res portInfo
	st := conn.ConnectionState()
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		// Имя из сертификата: CommonName, запасные варианты — SAN (DNS-имена / IP).
		name := c.Subject.CommonName
		if name == "" && len(c.DNSNames) > 0 {
			name = c.DNSNames[0]
		}
		if name == "" && len(c.IPAddresses) > 0 {
			name = c.IPAddresses[0].String()
		}
		if name == "" {
			name = "(без имени)"
		}
		res.Cert = truncate(fmt.Sprintf("CN=%s · выдал: %s · до %s",
			name, c.Issuer.CommonName, c.NotAfter.Format("2006-01-02")), 160)
	}

	// Дедлайн на всё: запись запроса + чтение ответа.
	conn.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: lantern/0.1\r\n\r\n", host)
	data, _ := io.ReadAll(io.LimitReader(conn, 32*1024))
	if len(data) > 0 {
		server := headerFromRaw(string(data), "Server")
		title := extractTitle(data)
		banner := "HTTPS"
		if server != "" {
			banner += " · " + server
		}
		if title != "" {
			banner += " · «" + title + "»"
		}
		res.Banner = truncate(banner, 160)
		res.Title = title
	}
	return res
}

// extractTitle находит <title> в HTML и схлопывает лишние пробелы.
func extractTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	title := sanitizeText(m[1])
	return truncate(title, 80)
}

// headerFromRaw ищет заголовок в сыром HTTP-ответе (для TLS-соединения,
// где мы читаем ответ вручную, а не через net/http).
func headerFromRaw(raw, name string) string {
	prefix := strings.ToLower(name) + ":"
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(strings.ToLower(line), prefix) {
			return sanitizeText([]byte(line[len(prefix):]))
		}
	}
	return ""
}

// sanitizeText делает текст безопасным для вывода в терминал:
// выкидывает управляющие символы (в том числе telnet-байты), заменяет
// переводы строк на пробелы и схлопывает повторяющиеся пробелы.
func sanitizeText(b []byte) string {
	// ToValidUTF8 убирает «битые» последовательности, которые часто
	// встречаются в телнет-согласованиях и бинарных баннерах.
	s := strings.ToValidUTF8(string(b), "")
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			sb.WriteRune(' ')
		case unicode.IsPrint(r):
			sb.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(sb.String()), " ")
}

// truncate обрезает строку до max символов (именно символов, а не байт),
// чтобы не разрезать многобайтовую кириллицу пополам.
func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}
