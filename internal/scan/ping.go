package scan

import (
	"context"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// pingSweep рассылает ICMP Echo Request всем целям и возвращает IP тех,
// кто ответил Echo Reply.
//
// Почему это работает без root: в Linux (и на Android) есть «ping-сокеты» —
// обычные UDP-подобные сокеты с протоколом IPPROTO_ICMP (SOCK_DGRAM).
// Права на них регулирует sysctl net.ipv4.ping_group_range; на Android
// он открыт для всех приложений, поэтому Termux может пинговать без root.
// Если сокет всё же запрещён (или сеть режет ICMP), функция тихо вернёт nil —
// сканер продолжит работать через TCP и mDNS/SSDP/NetBIOS.
func pingSweep(ctx context.Context, targets []string, timeout time.Duration) []string {
	// "udp4" в x/net/icmp — это как раз непривилегированный ping-сокет.
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return nil
	}
	defer conn.Close()

	// Закрываем сокет при отмене контекста (нажали q), чтобы ReadFrom не ждал.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()

	want := make(map[string]bool, len(targets))
	for i, ipStr := range targets {
		ip4 := net.ParseIP(ipStr).To4()
		if ip4 == nil {
			continue
		}
		key := ip4.String()
		want[key] = true

		// Обычный ICMP Echo Request: заголовок + 7 байт данных «lantern».
		msg := icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Code: 0,
			Body: &icmp.Echo{
				// ID ядро всё равно подменит своим для ping-сокета;
				// ответы нам доставляет только наш сокет.
				ID:   os.Getpid() & 0xffff,
				Seq:  i & 0xffff,
				Data: []byte("lantern"),
			},
		}
		raw, err := msg.Marshal(nil) // nil — без IPv6 pseudo-header
		if err != nil {
			continue
		}
		// Для не-привилегированного сокета адрес назначения — именно UDPAddr.
		_, _ = conn.WriteTo(raw, &net.UDPAddr{IP: ip4})
	}

	// Читаем ответы до общего дедлайна. Пришедшие ICMP-ошибки (например,
	// «хост недоступен») просто игнорируем: это не Echo Reply.
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	got := make(map[string]bool)
	var alive []string
	buf := make([]byte, 1500)

	for len(got) < len(want) {
		_ = conn.SetReadDeadline(deadline)
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			break // таймаут или сокет закрыт
		}
		msg, err := icmp.ParseMessage(1, buf[:n]) // 1 = протокол ICMPv4
		if err != nil {
			continue
		}
		if msg.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		udpAddr, ok := peer.(*net.UDPAddr)
		if !ok {
			continue
		}
		ip4 := udpAddr.IP.To4()
		if ip4 == nil {
			continue
		}
		key := ip4.String()
		if want[key] && !got[key] {
			got[key] = true
			alive = append(alive, key)
		}
	}
	return alive
}
