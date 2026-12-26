package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"sort"
	"strings"
	"time"
)

// NetBIOS Name Service (NBNS, UDP 137) — старый, но всё ещё полезный способ
// спросить Windows/Samba-компьютер о его имени. Мы шлём каждому IP запрос
// Node Status (NBSTAT, тип 0x21) на имя-звёздочку «*»; компьютер отвечает
// списком своих NetBIOS-имён. Фаервол может это заблокировать — тогда
// просто ничего не придёт, и это нормально.

const (
	nbnsPort   = 137
	nbnsTxID   = 0x4c41 // произвольный ID транзакции: "LA" (lantern)
	nbnsQType  = 0x0021 // NBSTAT — запрос статуса узла
	nbnsWait   = 800 * time.Millisecond
	nbnsNameSz = 15 // в NetBIOS имя занимает 15 байт + 1 байт суффикса
)

// nbnsEntry — одно имя из ответа NBSTAT.
type nbnsEntry struct {
	name   string
	suffix byte
	group  bool // групповое имя (WORKGROUP и т.п.) — не имя хоста
}

// nbnsNodeStatusQuery собирает запрос NBSTAT для имени «*».
//
// Формат имени в NetBIOS: 16 байт, каждый байт кодируется двумя символами
// 'A'..'P' (старший и младший полубайт). Звёздочка 0x2A → "CK", пробелы 0x20 → "CA".
// Перед именем стоит длина 0x20 (32 символа), после — нулевой байт.
func nbnsNodeStatusQuery() []byte {
	pkt := []byte{
		byte(nbnsTxID >> 8), byte(nbnsTxID & 0xff), // ID транзакции
		0x00, 0x00, // флаги: обычный запрос
		0x00, 0x01, // QDCOUNT = 1 вопрос
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
	}

	// 16-байтовое имя: '*' и 15 пробелов.
	var raw [16]byte
	raw[0] = '*'
	for i := 1; i < len(raw); i++ {
		raw[i] = ' '
	}
	pkt = append(pkt, 0x20) // длина закодированного имени — 32 байта
	for _, b := range raw {
		pkt = append(pkt, 'A'+(b>>4), 'A'+(b&0x0f))
	}
	pkt = append(pkt, 0x00) // конец имени

	pkt = append(pkt,
		0x00, nbnsQType, // QTYPE = NBSTAT
		0x00, 0x01, // QCLASS = IN
	)
	return pkt
}

// skipDNSName пропускает DNS-имя (обычные метки или указатель сжатия)
// и возвращает смещение сразу после него.
func skipDNSName(msg []byte, off int) (int, bool) {
	for {
		if off >= len(msg) {
			return 0, false
		}
		length := int(msg[off])
		switch {
		case length == 0:
			return off + 1, true
		case length&0xC0 == 0xC0: // указатель на другое место в пакете — 2 байта
			if off+1 >= len(msg) {
				return 0, false
			}
			return off + 2, true
		case length&0xC0 != 0: // зарезервированные варианты нам не нужны
			return 0, false
		default: // обычная метка
			off += 1 + length
		}
	}
}

// parseNBNSResponse разбирает ответ NBSTAT и возвращает список имён.
// Структура ответа похожа на DNS: заголовок 12 байт, вопросы, ответы.
// В ответе типа 0x21 лежит счётчик имён и по 18 байт на каждое имя:
// 15 байт имени + суффикс (тип службы) + 2 байта флагов.
func parseNBNSResponse(data []byte) []nbnsEntry {
	if len(data) < 12 {
		return nil
	}
	if binary.BigEndian.Uint16(data[0:2]) != nbnsTxID {
		return nil // чужой ответ
	}
	flags := binary.BigEndian.Uint16(data[2:4])
	if flags&0x8000 == 0 {
		return nil // это не ответ (QR=0), а запрос
	}
	qdCount := int(binary.BigEndian.Uint16(data[4:6]))
	anCount := int(binary.BigEndian.Uint16(data[6:8]))

	off := 12
	// Пропускаем вопросы (обычно их 0 в ответе, но на всякий случай).
	for i := 0; i < qdCount; i++ {
		next, ok := skipDNSName(data, off)
		if !ok || next+4 > len(data) {
			return nil
		}
		off = next + 4
	}

	var out []nbnsEntry
	for i := 0; i < anCount; i++ {
		next, ok := skipDNSName(data, off)
		if !ok || next+10 > len(data) {
			break
		}
		off = next
		rrType := binary.BigEndian.Uint16(data[off : off+2])
		rdLength := int(binary.BigEndian.Uint16(data[off+8 : off+10]))
		off += 10
		if rdLength < 0 || off+rdLength > len(data) {
			break
		}
		rdata := data[off : off+rdLength]
		off += rdLength

		if rrType != nbnsQType || len(rdata) < 1 {
			continue
		}
		count := int(rdata[0])
		for j := 0; j < count; j++ {
			base := 1 + j*(nbnsNameSz+3)
			if base+nbnsNameSz+3 > len(rdata) {
				break
			}
			rawName := string(rdata[base : base+nbnsNameSz])
			name := cleanText(strings.TrimRight(rawName, " \x00"))
			if name == "" {
				continue
			}
			out = append(out, nbnsEntry{
				name:   name,
				suffix: rdata[base+nbnsNameSz],
				group:  binary.BigEndian.Uint16(rdata[base+nbnsNameSz+1:base+nbnsNameSz+3])&0x8000 != 0,
			})
		}
	}
	return out
}

// pickNBNSName выбирает из списка имён самое похожее на имя компьютера:
// групповые имена (WORKGROUP) отбрасываем, предпочитаем суффикс 0x00
// (рабочая станция), затем 0x20 (файловый сервер).
func pickNBNSName(entries []nbnsEntry) string {
	best := ""
	bestScore := -1
	for _, e := range entries {
		if e.group {
			continue
		}
		score := 1
		switch e.suffix {
		case 0x00:
			score = 3
		case 0x20:
			score = 2
		}
		if score > bestScore {
			best, bestScore = e.name, score
		}
	}
	return best
}

// runNBNS опрашивает цели по NetBIOS и возвращает имена найденных хостов.
func runNBNS(ctx context.Context, targets []string) []Info {
	return runNBNSAt(ctx, targets, nbnsPort)
}

// runNBNSAt — то же самое, но с указанием порта: нужно для тестов,
// чтобы поднять поддельный NetBIOS-сервер на непривилегированном порту.
func runNBNSAt(ctx context.Context, targets []string, port int) []Info {
	if len(targets) == 0 {
		return nil
	}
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

	query := nbnsNodeStatusQuery()
	sent := 0
	for _, target := range targets {
		ip4 := net.ParseIP(target).To4()
		if ip4 == nil {
			continue
		}
		if _, err := conn.WriteToUDP(query, &net.UDPAddr{IP: ip4, Port: port}); err == nil {
			sent++
		}
	}
	if sent == 0 {
		return nil
	}

	deadline := time.Now().Add(nbnsWait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	byIP := make(map[string]string)
	buf := make([]byte, 2048)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		ip := src.IP.String()
		if _, ok := byIP[ip]; ok {
			continue
		}
		if name := pickNBNSName(parseNBNSResponse(buf[:n])); name != "" {
			byIP[ip] = name
		}
	}

	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	out := make([]Info, 0, len(ips))
	for _, ip := range ips {
		out = append(out, Info{IP: ip, Name: byIP[ip], Source: "NetBIOS"})
	}
	return out
}
