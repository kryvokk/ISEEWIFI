package model

import "testing"

// TestStoreApply проверяет, что события правильно собираются в устройство:
// порт не дублируется, баннер и title сохраняются, mDNS не перетирает
// уже найденное HTTP-имя, а сортировка идёт по числовому значению IP.
func TestStoreApply(t *testing.T) {
	s := NewStore()
	s.Apply(Event{Kind: EventProgress, Done: 5, Total: 10})
	s.Apply(Event{Kind: EventPortOpen, IP: "192.168.1.10", Port: 80, Service: "http", MAC: "AA:BB:CC:DD:EE:FF"})
	s.Apply(Event{Kind: EventPortOpen, IP: "192.168.1.10", Port: 80}) // дубликат — не должен добавиться
	s.Apply(Event{Kind: EventPortInfo, IP: "192.168.1.10", Port: 80, Banner: "HTTP 200 OK", Title: "Роутер"})
	s.Apply(Event{Kind: EventHostInfo, IP: "192.168.1.10", Name: "mDNS-имя", Source: "mDNS"})
	s.Apply(Event{Kind: EventHostInfo, IP: "192.168.1.2", Name: "Камера", Source: "SSDP"})

	if s.ProbesDone != 5 || s.ProbesTotal != 10 {
		t.Errorf("прогресс не обновился: %d/%d", s.ProbesDone, s.ProbesTotal)
	}

	d := s.Devices["192.168.1.10"]
	if d == nil {
		t.Fatal("устройство 192.168.1.10 не найдено")
	}
	if len(d.Ports) != 1 {
		t.Fatalf("ожидали 1 порт, получили %d", len(d.Ports))
	}
	if d.Ports[0].Banner != "HTTP 200 OK" || d.Ports[0].Service != "http" {
		t.Errorf("информация о порте не сохранилась: %+v", d.Ports[0])
	}
	if d.Hostname != "Роутер" || d.NameSource != "HTTP" {
		t.Errorf("имя устройства = %q (%s), хотели «Роутер» (HTTP)", d.Hostname, d.NameSource)
	}
	if d.MAC != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("MAC не сохранился: %q", d.MAC)
	}

	// Устройство, найденное только через mDNS/SSDP, тоже попадает в Store.
	if c := s.Devices["192.168.1.2"]; c == nil || c.Hostname != "Камера" {
		t.Errorf("устройство из SSDP потерялось: %+v", c)
	}

	// 192.168.1.2 должен идти раньше 192.168.1.10 (числовая, а не строковая сортировка).
	sorted := s.Sorted()
	if len(sorted) != 2 || sorted[0].IP != "192.168.1.2" || sorted[1].IP != "192.168.1.10" {
		t.Errorf("неверный порядок сортировки: %s, %s", sorted[0].IP, sorted[1].IP)
	}

	// После Reset хранилище снова пустое.
	s.Reset()
	if len(s.Devices) != 0 || s.ProbesDone != 0 {
		t.Errorf("Reset не очистил хранилище")
	}
}

// TestStoreHostAlive проверяет, что хост без открытых портов (ответил на ping
// или TCP RST) попадает в список устройств с Alive=true, а HostInfo тоже
// помечает устройство живым.
func TestStoreHostAlive(t *testing.T) {
	s := NewStore()
	s.Apply(Event{Kind: EventHostAlive, IP: "192.168.0.92", MAC: "AA:BB:CC:DD:EE:FF"})
	d := s.Devices["192.168.0.92"]
	if d == nil {
		t.Fatal("хост без портов не попал в хранилище")
	}
	if !d.Alive || d.MAC != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("Alive=%v MAC=%q", d.Alive, d.MAC)
	}
	if len(d.Ports) != 0 {
		t.Errorf("портов быть не должно: %+v", d.Ports)
	}

	s.Apply(Event{Kind: EventHostInfo, IP: "192.168.0.50", Name: "LAPTOP", Source: "NetBIOS"})
	info := s.Devices["192.168.0.50"]
	if info == nil || !info.Alive || info.Hostname != "LAPTOP" || info.NameSource != "NetBIOS" {
		t.Errorf("HostInfo применился неверно: %+v", info)
	}
}
