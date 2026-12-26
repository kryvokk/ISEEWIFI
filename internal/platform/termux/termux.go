// Пакет termux — тонкая обёртка над Termux:API.
// Все функции работают по принципу «best effort»: если Termux:API
// не установлен или команда недоступна, возвращается ошибка,
// а вызывающий код просто её игнорирует и продолжает работу.
package termux

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"time"
)

// WifiInfo — информация о текущем Wi-Fi-подключении
// (поля соответствуют JSON от `termux-wifi-connectioninfo`).
type WifiInfo struct {
	SSID    string `json:"ssid"`
	IP      string `json:"ip"`
	Gateway string `json:"gateway"`
	MAC     string `json:"macAddress"`
}

// Wifi запрашивает у Termux:API данные о Wi-Fi-подключении.
// На Android 10+ имя сети (SSID) может быть скрыто без разрешения
// на геолокацию — в этом случае возвращается ошибка, а не мусорное имя.
func Wifi() (WifiInfo, error) {
	var info WifiInfo
	if _, err := exec.LookPath("termux-wifi-connectioninfo"); err != nil {
		return info, errors.New("termux-api не установлен")
	}

	// Контекст с таймаутом: если API завис, не блокируем запуск программы.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	out, err := exec.CommandContext(ctx, "termux-wifi-connectioninfo").Output()
	if err != nil {
		return info, err
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &info); err != nil {
		return info, err
	}

	// Некоторые версии Android отдают SSID в кавычках или заглушку.
	info.SSID = strings.Trim(info.SSID, `"`)
	if strings.HasPrefix(info.SSID, "<unknown") {
		info.SSID = ""
	}
	return info, nil
}

// NotificationsAvailable сообщает, можно ли отправлять уведомления.
func NotificationsAvailable() bool {
	_, err := exec.LookPath("termux-notification")
	return err == nil
}

// Notify показывает уведомление в шторке Android через Termux:API.
// id позволяет обновлять одно и то же уведомление, а не плодить новые.
func Notify(title, content string) error {
	if !NotificationsAvailable() {
		return errors.New("termux-notification недоступен")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "termux-notification",
		"--title", title,
		"--content", content,
		"--id", "lantern-new-device",
		"--priority", "high",
	)
	return cmd.Run()
}
