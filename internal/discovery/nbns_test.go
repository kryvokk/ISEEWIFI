package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"
)

// TestNBNSQuery проверяет байты запроса NBSTAT: заголовок, кодировку имени «*»
// (CK + CA*15) и QTYPE=0x0021.
func TestNBNSQuery(t *testing.T) {
	wantHex := "4c4100000001000000000000" + "20" + "434b" + strings.Repeat("4341", 15) + "00" + "0021" + "0001"
	want, err := hex.DecodeString(wantHex)
	if err != nil {
		t.Fatalf("ошибка в тесте: %v", err)
	}
	if got := nbnsNodeStatusQuery(); !bytes.Equal(got, want) {
		t.Fatalf("запрос NBSTAT неверный:\n got %x\nwant %x", got, want)
	}
}

// TestParseNBNSResponse собирает синтетический ответ NBSTAT (как от Windows)
// и проверяет, что парсер вытаскивает имя компьютера и отбрасывает группу.
func TestParseNBNSResponse(t *testing.T) {
	pkt := []byte{
		byte(nbnsTxID >> 8), byte(nbnsTxID & 0xff),
		0x84, 0x00, // ответ, authoritative
		0x00, 0x01, // QDCOUNT = 1 (вопрос эхом)
		0x00, 0x01, // ANCOUNT = 1
		0x00, 0x00,
		0x00, 0x00,
	}
	// Вопрос: закодированное имя "*" + тип NBSTAT + класс IN.
	pkt = append(pkt, 0x20)
	raw := [16]byte{'*'}
	for i := 1; i < len(raw); i++ {
		raw[i] = ' '
	}
	for _, b := range raw {
		pkt = append(pkt, 'A'+(b>>4), 'A'+(b&0x0f))
	}
	pkt = append(pkt, 0x00, 0x00, 0x21, 0x00, 0x01)

	// Ответ: указатель на вопрос (C0 0C), тип NBSTAT, класс IN, TTL 0, RDATA.
	pkt = append(pkt, 0xC0, 0x0C, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
	entry := func(name string, suffix byte, flags uint16) []byte {
		b := make([]byte, 18)
		copy(b[:15], name)
		for i := len(name); i < 15; i++ {
			b[i] = ' '
		}
		b[15] = suffix
		binary.BigEndian.PutUint16(b[16:18], flags)
		return b
	}
	var rdata []byte
	rdata = append(rdata, 2) // два имени
	rdata = append(rdata, entry("LAPTOP-TEST", 0x00, 0x0400)...)
	rdata = append(rdata, entry("WORKGROUP", 0x00, 0x8400)...) // групповая запись
	pkt = append(pkt, 0x00, byte(len(rdata)))                  // RDLENGTH (тут < 256)
	pkt = append(pkt, rdata...)

	entries := parseNBNSResponse(pkt)
	if len(entries) != 2 {
		t.Fatalf("ожидали 2 записи, получили %d: %+v", len(entries), entries)
	}
	if entries[0].name != "LAPTOP-TEST" || entries[0].group {
		t.Errorf("первая запись разобрана неверно: %+v", entries[0])
	}
	if !entries[1].group {
		t.Errorf("WORKGROUP должна быть групповой: %+v", entries[1])
	}
	if got := pickNBNSName(entries); got != "LAPTOP-TEST" {
		t.Errorf("pickNBNSName = %q, хотели LAPTOP-TEST", got)
	}
}

// TestRunNBNSEndToEnd поднимает поддельный NetBIOS-сервер на loopback
// (на случайном порту) и проверяет, что runNBNSAt реально шлёт запрос,
// принимает ответ и возвращает имя с источником NetBIOS.
func TestRunNBNSEndToEnd(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("не удалось поднять UDP-сервер: %v", err)
	}
	defer srv.Close()
	port := srv.LocalAddr().(*net.UDPAddr).Port

	// Готовим ответ NBSTAT один раз.
	entry := func(name string, suffix byte, flags uint16) []byte {
		b := make([]byte, 18)
		copy(b[:15], name)
		for i := len(name); i < 15; i++ {
			b[i] = ' '
		}
		b[15] = suffix
		binary.BigEndian.PutUint16(b[16:18], flags)
		return b
	}
	rdata := append([]byte{1}, entry("LAPTOP-TEST", 0x00, 0x0400)...)
	answer := []byte{0xC0, 0x0C, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, byte(len(rdata))}
	answer = append(answer, rdata...)

	// Отвечаем на первый пришедший запрос.
	go func() {
		buf := make([]byte, 2048)
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := srv.ReadFromUDP(buf)
		if err != nil || n < 12 {
			return
		}
		query := buf[:n]
		// Эхо вопроса: всё после 12-байтового заголовка запроса.
		resp := append([]byte{}, query[0], query[1])
		resp = append(resp, 0x84, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
		resp = append(resp, query[12:]...)
		resp = append(resp, answer...)
		_, _ = srv.WriteToUDP(resp, addr)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	infos := runNBNSAt(ctx, []string{"127.0.0.1"}, port)
	if len(infos) != 1 {
		t.Fatalf("ожидали 1 имя, получили %+v", infos)
	}
	if infos[0].IP != "127.0.0.1" || infos[0].Name != "LAPTOP-TEST" || infos[0].Source != "NetBIOS" {
		t.Errorf("неожиданный результат: %+v", infos[0])
	}
}
