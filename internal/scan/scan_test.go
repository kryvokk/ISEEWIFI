package scan

import (
	"context"
	"net"
	"testing"
	"time"

	"lantern/internal/model"
)

// TestProbeRefusedMarksAlive проверяет, что TCP RST (connection refused)
// на закрытом порту помечает хост живым через EventHostAlive, но не создаёт
// ложный открытый порт.
func TestProbeRefusedMarksAlive(t *testing.T) {
	// Занимаем свободный порт на loopback и сразу закрываем его:
	// подключение к нему даст ECONNREFUSED (TCP RST).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("не удалось занять порт: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	events := make(chan model.Event, 32)
	s := New(Options{
		Targets:     []string{"127.0.0.1"},
		Ports:       []int{port},
		Workers:     1,
		Timeout:     300 * time.Millisecond,
		Ping:        false,
		Discovery:   false,
		GrabBanners: false,
	}, events)

	go func() {
		s.Run(context.Background())
		close(events)
	}()

	alive, portOpen := false, false
	for ev := range events {
		switch ev.Kind {
		case model.EventHostAlive:
			if ev.IP == "127.0.0.1" {
				alive = true
			}
		case model.EventPortOpen:
			portOpen = true
		}
	}
	if !alive {
		t.Fatalf("ожидали EventHostAlive для 127.0.0.1 (закрытый порт %d)", port)
	}
	if portOpen {
		t.Fatal("закрытый порт не должен считаться открытым")
	}
}
