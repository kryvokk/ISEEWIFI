package scan

import (
	"context"
	"testing"
	"time"

	"golang.org/x/net/icmp"
)

// TestPingSweepLocalhost проверяет реальный ICMP-путь на непривилегированном
// ping-сокете: пинг 127.0.0.1 должен вернуться. Если в системе ping-сокеты
// запрещены (net.ipv4.ping_group_range), тест пропускается — в Termux/Android
// этот диапазон открыт для приложений.
func TestPingSweepLocalhost(t *testing.T) {
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		t.Skipf("ping-сокеты недоступны: %v", err)
	}
	conn.Close()

	got := pingSweep(context.Background(), []string{"127.0.0.1"}, 600*time.Millisecond)
	if len(got) != 1 || got[0] != "127.0.0.1" {
		t.Fatalf("ожидали ответ от 127.0.0.1, получили %v", got)
	}
}
