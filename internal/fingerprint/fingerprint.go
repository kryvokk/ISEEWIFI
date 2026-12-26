// Пакет fingerprint пытается определить производителя и тип устройства
// по MAC-адресу, открытым портам, баннерам и имени.
// Все выводы — эвристики: «роутер» в таблице означает «похоже на роутер»,
// а не гарантию.
package fingerprint

import (
	_ "embed"
	"strings"

	"lantern/internal/model"
)

//go:embed oui.csv
var ouiCSV string

// oui — карта «префикс MAC → производитель», строится один раз при старте.
var oui = parseOUI(ouiCSV)

// parseOUI разбирает CSV: строки "префикс,производитель",
// пустые строки и строки-комментарии (#...) пропускаются.
func parseOUI(data string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, vendor, ok := strings.Cut(line, ",")
		if !ok {
			continue
		}
		m[strings.ToUpper(strings.TrimSpace(prefix))] = strings.TrimSpace(vendor)
	}
	return m
}

// normalizeMAC приводит MAC к виду "AA:BB:CC:DD:EE:FF".
func normalizeMAC(mac string) string {
	s := strings.ToUpper(strings.TrimSpace(mac))
	s = strings.ReplaceAll(s, "-", ":")
	return s
}

// Vendor возвращает производителя по первым трём байтам MAC-адреса.
// OUI (Organizationally Unique Identifier) — это как раз эти три байта,
// которые IEEE выдаёт производителям сетевых карт.
func Vendor(mac string) string {
	norm := normalizeMAC(mac)
	if len(norm) < 8 {
		return ""
	}
	return oui[norm[:8]]
}

// containsAny проверяет, содержит ли строка s любую из подстрок subs.
func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// GuessType угадывает тип устройства по совокупности признаков.
// Порядок проверок важен: от самых характерных признаков к общим.
func GuessType(d *model.Device) string {
	// Собираем все «текстовые улики» в одну строку в нижнем регистре.
	var sb strings.Builder
	sb.WriteString(d.Hostname)
	sb.WriteString(" ")
	sb.WriteString(d.Model)
	sb.WriteString(" ")
	sb.WriteString(d.Vendor)
	ports := make(map[int]bool, len(d.Ports))
	for _, p := range d.Ports {
		ports[p.Number] = true
		sb.WriteString(" ")
		sb.WriteString(p.Service)
		sb.WriteString(" ")
		sb.WriteString(p.Banner)
		sb.WriteString(" ")
		sb.WriteString(p.Cert)
	}
	text := strings.ToLower(sb.String())
	vendor := strings.ToLower(d.Vendor)
	host := strings.ToUpper(d.Hostname)

	switch {
	// 1. Камеры: RTSP-поток (554) или характерные баннеры/вендоры.
	case ports[554] || containsAny(text, "hikvision", "dahua", "netsurveillance", "ipcam", "onvif", "reolink", "rtsp"):
		return "камера"

	// 2. Принтеры: RAW-печать (9100), IPP (631), LPD (515).
	case ports[9100] || ports[631] || ports[515] || containsAny(text, "printer", "jetdirect", "ipp"):
		return "принтер"

	// 3. Медиа: Chromecast/Google Cast (8009), AirPlay, Sonos, Plex (32400).
	case ports[8009] || ports[32400] || containsAny(text, "chromecast", "googlecast", "airplay", "sonos", "plex", "kodi", "androidtv", "android tv"):
		return "медиа"

	// 4. IoT: MQTT (1883/8883) или типичные производители микроконтроллеров.
	case ports[1883] || ports[8883] || containsAny(vendor, "espressif", "tuya", "sonoff", "shelly", "itead"):
		return "IoT"

	// 5. Windows-ПК: RDP (3389) или типичное имя компьютера Windows,
	// полученное через NetBIOS/mDNS (например, DESKTOP-ABC123, LAPTOP-1A2B3C).
	case ports[3389] || strings.HasPrefix(host, "DESKTOP-") || strings.HasPrefix(host, "LAPTOP-"):
		return "Windows-ПК"

	// 6. Роутеры и сетевое оборудование: по вендору.
	case containsAny(vendor, "tp-link", "mikrotik", "ubiquiti", "cisco", "d-link", "netgear", "asus", "zyxel", "tenda", "mercusys", "keenetic"):
		return "роутер"

	// 7. NAS и файловые серверы: SMB (445/139), AFP (548).
	case ports[445] || ports[139] || ports[548]:
		return "NAS"

	// 8. Telnet + веб-интерфейс — типичная связка встраиваемых устройств.
	case ports[23] && (ports[80] || ports[443]):
		return "роутер / IoT"

	// 9. Raspberry Pi.
	case containsAny(vendor, "raspberry"):
		return "Raspberry Pi"

	// 10. Обычный Linux/Unix с SSH.
	case ports[22]:
		return "Linux / SSH"

	// 11. Просто известные вендоры смартфонов/техники.
	// Подписи короткие, чтобы помещаться в колонку таблицы на телефоне.
	case containsAny(vendor, "apple"):
		return "техника Apple"
	case containsAny(vendor, "samsung"):
		return "Samsung"
	case containsAny(vendor, "sony", "lg electronics"):
		return "ТВ / медиа"
	case containsAny(vendor, "huawei", "xiaomi"):
		return "смартфон"

	// 12. Похоже просто на веб-интерфейс.
	case ports[80] || ports[443] || ports[8080] || ports[8443]:
		return "веб-интерфейс"
	}

	// 13. Хост точно ответил (ping / TCP RST / mDNS / SSDP / NetBIOS),
	// но характерных сервисов не видно — честно называем его «хост в сети».
	if d.Alive {
		return "хост в сети"
	}
	return "?"
}

// Apply заполняет у устройства поля Vendor и Type.
// Функция идемпотентна: её можно вызывать повторно после обновления данных.
func Apply(d *model.Device) {
	if d.Vendor == "" && d.MAC != "" {
		d.Vendor = Vendor(d.MAC)
	}
	d.Type = GuessType(d)
}
