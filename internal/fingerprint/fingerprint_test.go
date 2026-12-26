package fingerprint

import (
	"testing"

	"lantern/internal/model"
)

// TestVendor проверяет поиск производителя по OUI (регистр букв не важен).
func TestVendor(t *testing.T) {
	if v := Vendor("B8:27:EB:11:22:33"); v != "Raspberry Pi Foundation" {
		t.Errorf("Vendor(Raspberry Pi) = %q", v)
	}
	if v := Vendor("00:1b:63-aa-bb-cc"); v != "Apple" {
		t.Errorf("Vendor(Apple в нижнем регистре) = %q", v)
	}
	if v := Vendor("02:00:00:00:00:01"); v != "" {
		t.Errorf("для неизвестного префикса ожидали пустую строку, получили %q", v)
	}
}

// TestGuessType проверяет несколько эвристик: камера по RTSP,
// принтер по 9100, роутер по вендору, IoT по MQTT.
func TestGuessType(t *testing.T) {
	cases := []struct {
		name string
		dev  model.Device
		want string
	}{
		{
			name: "камера по порту 554",
			dev:  model.Device{Ports: []model.Port{{Number: 80}, {Number: 554, Service: "rtsp"}}},
			want: "камера",
		},
		{
			name: "принтер по порту 9100",
			dev:  model.Device{Ports: []model.Port{{Number: 9100, Service: "jetdirect"}}},
			want: "принтер",
		},
		{
			name: "роутер по вендору TP-Link",
			dev:  model.Device{Vendor: "TP-Link", Ports: []model.Port{{Number: 80}, {Number: 443}}},
			want: "роутер",
		},
		{
			name: "IoT по MQTT",
			dev:  model.Device{Ports: []model.Port{{Number: 1883, Service: "mqtt"}}},
			want: "IoT",
		},
		{
			name: "Windows-ноутбук по имени NetBIOS",
			dev:  model.Device{Hostname: "LAPTOP-7F3K2Q", Alive: true},
			want: "Windows-ПК",
		},
		{
			name: "живой хост без известных сервисов",
			dev:  model.Device{Alive: true},
			want: "хост в сети",
		},
		{
			name: "пустое устройство",
			dev:  model.Device{},
			want: "?",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := GuessType(&tc.dev); got != tc.want {
				t.Errorf("GuessType = %q, хотели %q", got, tc.want)
			}
		})
	}
}
