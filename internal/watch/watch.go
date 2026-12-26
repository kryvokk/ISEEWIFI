// Пакет watch хранит историю устройств между запусками программы,
// чтобы помечать новые устройства и отправлять уведомление.
package watch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"lantern/internal/model"
)

// Record — одна запись о ранее виденном устройстве.
type Record struct {
	LastSeen time.Time `json:"last_seen"`
	Hostname string    `json:"hostname,omitempty"`
	Vendor   string    `json:"vendor,omitempty"`
}

// State — состояние между запусками: карта «ключ устройства → запись».
type State struct {
	Updated time.Time         `json:"updated"`
	Devices map[string]Record `json:"devices"`
}

// DefaultPath возвращает путь к файлу состояния: ~/.lantern/state.json.
func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".lantern-state.json"
	}
	return filepath.Join(home, ".lantern", "state.json")
}

// Load читает состояние с диска.
// Второй результат — был ли файл вообще: при самом первом запуске
// «новых» устройств быть не должно, мы просто запоминаем сеть.
func Load(path string) (State, bool) {
	empty := State{Devices: map[string]Record{}}
	data, err := os.ReadFile(path)
	if err != nil {
		return empty, false
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		// Битый файл не должен ронять сканер — считаем, что истории нет.
		return empty, false
	}
	if st.Devices == nil {
		st.Devices = map[string]Record{}
	}
	return st, true
}

// Key — идентификатор устройства для истории.
// MAC надёжнее IP (DHCP может выдать другой адрес), но если MAC недоступен
// (Termux без доступа к ARP), остаётся только IP.
func Key(d *model.Device) string {
	if d.MAC != "" {
		return d.MAC + "|" + d.IP
	}
	return "ip|" + d.IP
}

// CompareAndSave помечает новые устройства, обновляет файл состояния
// и возвращает список новых устройств.
//
// Логика: устройство считается новым, если его ключа нет в истории.
// История накапливается (устройства, пропавшие из сети, из неё не удаляются),
// поэтому «новое» срабатывает один раз — когда устройство впервые появилось.
func CompareAndSave(path string, devices []*model.Device) ([]*model.Device, error) {
	prev, hadPrev := Load(path)
	now := time.Now()
	var fresh []*model.Device

	for _, d := range devices {
		d.IsNew = false
		key := Key(d)
		if hadPrev {
			if _, seen := prev.Devices[key]; !seen {
				d.IsNew = true
				fresh = append(fresh, d)
			}
		}
	}

	next := State{Updated: now, Devices: make(map[string]Record, len(prev.Devices)+len(devices))}
	for k, v := range prev.Devices {
		next.Devices[k] = v
	}
	for _, d := range devices {
		next.Devices[Key(d)] = Record{LastSeen: now, Hostname: d.Hostname, Vendor: d.Vendor}
	}

	if err := save(path, next); err != nil {
		return fresh, err
	}
	return fresh, nil
}

// save записывает состояние в JSON-файл, создавая каталог при необходимости.
func save(path string, st State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o600)
}
