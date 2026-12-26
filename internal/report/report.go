// Пакет report сохраняет результаты скана в JSON-файл.
// JSON удобно потом сравнивать между запусками или обрабатывать скриптами.
package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"lantern/internal/model"
)

// Report — итоговый отчёт одного скана.
type Report struct {
	GeneratedAt time.Time       `json:"generated_at"`
	Interface   string          `json:"interface,omitempty"`
	Subnet      string          `json:"subnet,omitempty"`
	SSID        string          `json:"ssid,omitempty"`
	Targets     int             `json:"targets"`
	Ports       int             `json:"ports"`
	Devices     []*model.Device `json:"devices"`
}

// WriteJSON сериализует отчёт в человекочитаемый JSON (с отступами)
// и записывает его по пути path, создавая каталоги при необходимости.
func WriteJSON(path string, r Report) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}
