// Пакет tui рисует интерфейс в терминале (TUI) на библиотеке Bubble Tea.
// Архитектура классическая для Bubble Tea (подход Elm):
//   - Model   — всё состояние экрана;
//   - Update  — единственное место, где состояние меняется по сообщениям;
//   - View    — превращает состояние в строки для терминала.
//
// Сканер работает в отдельной горутине и общается с TUI только через канал
// событий, поэтому гонок данных нет: состояние меняет только Update.
package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"lantern/internal/fingerprint"
	"lantern/internal/model"
)

// Config — всё, что TUI нужно знать о внешнем мире.
type Config struct {
	SSID    string
	Iface   string
	Subnet  string
	Targets int
	Ports   int
	Workers int
	Timeout time.Duration

	// RunScan запускает сканирование и пишет события в out.
	// Канал out создаёт TUI; RunScan обязан закрыть его по завершении.
	RunScan func(ctx context.Context, out chan<- model.Event)

	// OnDone вызывается один раз после завершения скана (в том же потоке,
	// что и Update). Здесь main помечает новые устройства, сохраняет
	// состояние и отчёт, шлёт уведомление.
	OnDone func(store *model.Store)
}

// ---------------------------------------------------------------------------
// Сообщения (Msg) Bubble Tea
// ---------------------------------------------------------------------------

// scanEventMsg — очередное событие от сканера.
type scanEventMsg struct{ ev model.Event }

// scanDoneMsg — канал событий закрыт, сканирование завершено.
type scanDoneMsg struct{}

// spinnerTickMsg — тик анимации (раз в 120 мс).
type spinnerTickMsg time.Time

// ---------------------------------------------------------------------------
// Стили
// ---------------------------------------------------------------------------

var (
	styleAccent = lipgloss.NewStyle().Foreground(lipgloss.Color("#00FF9F")).Bold(true)
	styleDim    = lipgloss.NewStyle().Foreground(lipgloss.Color("#5C6B73"))
	styleText   = lipgloss.NewStyle().Foreground(lipgloss.Color("#D7E4E0"))
	styleNew    = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFD866")).Bold(true)
	styleCyan   = lipgloss.NewStyle().Foreground(lipgloss.Color("#5CE1E6"))
	styleSel    = lipgloss.NewStyle().Background(lipgloss.Color("#103C33")).Foreground(lipgloss.Color("#E8FFF8")).Bold(true)
)

// spinnerFrames — кадры «крутилки» (шрифт Брайля).
var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

// Model — состояние TUI.
type Model struct {
	cfg   Config
	store *model.Store

	events chan model.Event
	cancel context.CancelFunc

	scanning bool          // идёт ли скан прямо сейчас
	finished bool          // скан хотя бы раз успешно завершился
	spinner  int           // номер текущего кадра спиннера
	selected int           // индекс выбранного устройства в отсортированном списке
	detail   bool          // открыта ли карточка устройства
	scroll   int           // прокрутка карточки устройства
	width    int           // ширина терминала
	height   int           // высота терминала
	started  time.Time     // время начала текущего скана
	elapsed  time.Duration // длительность последнего завершённого скана
}

// New создаёт модель с разумными размерами экрана по умолчанию
// (реальный размер придёт сообщением WindowSizeMsg).
func New(cfg Config) *Model {
	return &Model{
		cfg:    cfg,
		store:  model.NewStore(),
		width:  80,
		height: 24,
	}
}

// Init вызывается Bubble Tea один раз при старте программы.
func (m *Model) Init() tea.Cmd {
	return tea.Batch(m.beginScan(), spinnerTick())
}

// beginScan сбрасывает результаты, создаёт новый контекст и канал
// и запускает сканирование в отдельной горутине.
// Возвращает команду, которая начнёт читать события из канала.
func (m *Model) beginScan() tea.Cmd {
	if m.cancel != nil {
		m.cancel()
	}
	m.store.Reset()
	m.scanning = true
	m.finished = false
	m.detail = false
	m.selected = 0
	m.scroll = 0
	m.spinner = 0
	m.started = time.Now()

	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	events := make(chan model.Event, 512)
	m.events = events

	run := m.cfg.RunScan // копия указателя на функцию — безопасно для горутины
	go func() {
		// Закрытие канала — сигнал TUI «скан завершён» (см. waitEvent).
		defer close(events)
		run(ctx, events)
	}()

	return waitEvent(events)
}

// waitEvent — команда Bubble Tea: ждёт следующее событие из канала.
// После обработки каждого события Update снова вызывает waitEvent,
// поэтому чтение идёт непрерывно, а UI остаётся отзывчивым.
func waitEvent(ch <-chan model.Event) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return scanDoneMsg{}
		}
		return scanEventMsg{ev: ev}
	}
}

// spinnerTick планирует следующий тик анимации.
func spinnerTick() tea.Cmd {
	return tea.Tick(120*time.Millisecond, func(t time.Time) tea.Msg {
		return spinnerTickMsg(t)
	})
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update — центральный обработчик сообщений. Здесь НЕЛЬЗЯ делать долгие
// операции: всё, что может занять время, возвращается как tea.Cmd.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height

	case spinnerTickMsg:
		if m.scanning {
			m.spinner++
			return m, spinnerTick()
		}

	case scanEventMsg:
		m.store.Apply(msg.ev)
		// Держим курсор в пределах списка.
		if n := len(m.store.Devices); m.selected >= n {
			if n > 0 {
				m.selected = n - 1
			} else {
				m.selected = 0
			}
		}
		return m, waitEvent(m.events)

	case scanDoneMsg:
		m.scanning = false
		m.finished = true
		m.elapsed = time.Since(m.started)
		if m.cancel != nil {
			m.cancel()
			m.cancel = nil
		}
		if n := len(m.store.Devices); m.selected >= n {
			if n > 0 {
				m.selected = n - 1
			} else {
				m.selected = 0
			}
		}
		// main помечает новые устройства, пишет состояние и отчёт.
		if m.cfg.OnDone != nil {
			m.cfg.OnDone(m.store)
		}

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

// handleKey обрабатывает нажатия клавиш.
func (m *Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	devices := m.store.Sorted()

	switch msg.String() {
	case "ctrl+c", "q":
		if m.cancel != nil {
			m.cancel()
		}
		return m, tea.Quit

	case "r":
		if !m.scanning {
			return m, tea.Batch(m.beginScan(), spinnerTick())
		}

	case "up", "k":
		if m.detail {
			if m.scroll > 0 {
				m.scroll--
			}
		} else if m.selected > 0 {
			m.selected--
		}

	case "down", "j":
		if m.detail {
			if len(devices) > 0 {
				sel := m.selected
				if sel >= len(devices) {
					sel = len(devices) - 1
				}
				lines := m.detailLines(devices[sel], m.width)
				if m.scroll < len(lines)-m.detailViewHeight() {
					m.scroll++
				}
			}
		} else if m.selected < len(devices)-1 {
			m.selected++
		}

	case "enter":
		if !m.detail && !m.scanning && len(devices) > 0 {
			m.detail = true
			m.scroll = 0
		}

	case "esc", "backspace":
		if m.detail {
			m.detail = false
		}
	}
	return m, nil
}

// ---------------------------------------------------------------------------
// View
// ---------------------------------------------------------------------------

// View рисует текущий экран. Bubble Tea вызывает его после каждого сообщения.
func (m *Model) View() string {
	if m.detail {
		devices := m.store.Sorted()
		if len(devices) > 0 {
			sel := m.selected
			if sel >= len(devices) {
				sel = len(devices) - 1
			}
			return m.viewDetail(devices[sel])
		}
	}
	if m.finished && !m.scanning {
		return m.viewResults()
	}
	return m.viewScanning()
}

// viewScanning — экран идущего сканирования с прогресс-баром и живым списком.
func (m *Model) viewScanning() string {
	var b strings.Builder

	b.WriteString(styleAccent.Render("lantern") + styleDim.Render(" · разведка локальной сети") + "\n")
	if line := m.contextLine(); line != "" {
		b.WriteString(styleDim.Render(line) + "\n")
	}
	params := fmt.Sprintf("Цели: %d  ·  Порты: %d  ·  Воркеров: %d  ·  Таймаут: %s",
		m.cfg.Targets, m.cfg.Ports, m.cfg.Workers, m.cfg.Timeout)
	b.WriteString(styleDim.Render(params) + "\n\n")

	done, total := m.store.ProbesDone, m.store.ProbesTotal
	pct := 0
	if total > 0 {
		pct = done * 100 / total
	}
	// Ширина прогресс-бара подстраивается под экран.
	barW := m.width - 28
	if barW > 30 {
		barW = 30
	}
	if barW < 8 {
		barW = 8
	}
	frame := spinnerFrames[m.spinner%len(spinnerFrames)]
	b.WriteString(fmt.Sprintf("%s %s %d/%d (%d%%)\n",
		styleAccent.Render(frame), progressBar(done, total, barW), done, total, pct))

	devices := m.store.Sorted()
	openPorts := 0
	for _, d := range devices {
		openPorts += len(d.Ports)
	}
	b.WriteString(fmt.Sprintf("Найдено устройств: %d  ·  открытых портов: %d  ·  прошло: %s\n\n",
		len(devices), openPorts, formatDuration(time.Since(m.started))))

	if len(devices) == 0 {
		b.WriteString(styleDim.Render("  Пока никого не нашли — сканирую…") + "\n")
	} else {
		b.WriteString(m.renderHeaderRow() + "\n")
		maxRows := m.height - 10
		if maxRows < 1 {
			maxRows = 1
		}
		for i, d := range devices {
			if i >= maxRows {
				b.WriteString(styleDim.Render(fmt.Sprintf("  … и ещё %d", len(devices)-maxRows)) + "\n")
				break
			}
			b.WriteString(renderRow(d, false, m.width) + "\n")
		}
	}

	b.WriteString("\n" + styleDim.Render("q — прервать и выйти"))
	return b.String()
}

// viewResults — экран с результатами завершённого скана.
func (m *Model) viewResults() string {
	devices := m.store.Sorted()
	var b strings.Builder

	b.WriteString(styleAccent.Render("lantern") + styleDim.Render(" · скан завершён за "+formatDuration(m.elapsed)) + "\n")
	if line := m.contextLine(); line != "" {
		b.WriteString(styleDim.Render(line) + "\n")
	}

	newCount := 0
	for _, d := range devices {
		if d.IsNew {
			newCount++
		}
	}
	summary := fmt.Sprintf("Найдено устройств: %d", len(devices))
	if newCount > 0 {
		summary += styleNew.Render(fmt.Sprintf("  ·  новых: %d ★", newCount))
	}
	b.WriteString(summary + "\n\n")

	if len(devices) == 0 {
		b.WriteString(styleDim.Render(
			"  В сети никого не нашли: проверенные порты закрыты, ping и mDNS/SSDP/NetBIOS молчат.\n"+
				"  Попробуй другой список портов или проверь, не включена ли изоляция клиентов в Wi-Fi.") + "\n")
	} else {
		b.WriteString(m.renderHeaderRow() + "\n")

		maxRows := m.height - 9
		if maxRows < 1 {
			maxRows = 1
		}
		// Если выбранное устройство ниже видимой области — прокручиваем список.
		start := 0
		if m.selected >= maxRows {
			start = m.selected - maxRows + 1
		}
		end := start + maxRows
		if end > len(devices) {
			end = len(devices)
		}
		for i := start; i < end; i++ {
			b.WriteString(renderRow(devices[i], i == m.selected, m.width) + "\n")
		}
		if len(devices) > maxRows {
			b.WriteString(styleDim.Render(fmt.Sprintf("  … устройство %d из %d (прокрутка ↑↓)", m.selected+1, len(devices))) + "\n")
		}
	}

	b.WriteString("\n" + styleDim.Render("↑↓ — выбор · Enter — подробно · r — новый скан · q — выход"))
	return b.String()
}

// viewDetail — карточка одного устройства с прокруткой.
func (m *Model) viewDetail(d *model.Device) string {
	lines := m.detailLines(d, m.width)
	visible := m.detailViewHeight()

	// Защита от выхода за границы при изменении размера окна.
	offset := m.scroll
	if offset > len(lines)-visible {
		offset = len(lines) - visible
	}
	if offset < 0 {
		offset = 0
	}
	end := offset + visible
	if end > len(lines) {
		end = len(lines)
	}

	var b strings.Builder
	b.WriteString(styleAccent.Render("lantern") + styleDim.Render(" · карточка устройства") + "\n")
	b.WriteString(styleCyan.Bold(true).Render(d.IP) + "\n")
	b.WriteString(styleDim.Render(strings.Repeat("─", min(m.width, 60))) + "\n")
	for _, l := range lines[offset:end] {
		b.WriteString(l + "\n")
	}

	footer := "↑↓ — прокрутка · Esc — назад · q — выход"
	if len(lines) > visible {
		footer = fmt.Sprintf("строки %d–%d из %d  ·  %s", offset+1, end, len(lines), footer)
	}
	b.WriteString("\n" + styleDim.Render(footer))
	return b.String()
}

// detailViewHeight — сколько строк карточки помещается на экране.
// Вычитаем заголовок (3 строки), подсказку и небольшой запас.
func (m *Model) detailViewHeight() int {
	h := m.height - 6
	if h < 3 {
		h = 3
	}
	return h
}

// detailLines собирает содержимое карточки устройства в виде готовых
// (уже окрашенных и перенесённых) строк. Отдельная функция нужна ещё и
// для того, чтобы знать общее число строк при прокрутке.
func (m *Model) detailLines(d *model.Device, width int) []string {
	fingerprint.Apply(d)

	w := width - 2
	if w < 20 {
		w = 20
	}
	var lines []string

	// addField добавляет строку «  Подпись: значение» с переносом значения
	// по словам. Переносим «сырой» текст ДО окраски — так ANSI-коды не мешают
	// считать ширину строки.
	addField := func(label, value string, style lipgloss.Style) {
		if value == "" {
			return
		}
		prefix := "  " + label + ": "
		cont := strings.Repeat(" ", lipgloss.Width(prefix))
		chunks := wrapPlain(value, w-lipgloss.Width(prefix))
		for i, ch := range chunks {
			p := prefix
			if i > 0 {
				p = cont
			}
			lines = append(lines, styleDim.Render(p)+style.Render(ch))
		}
	}

	name := d.Hostname
	if name != "" && d.NameSource != "" {
		name += "  (" + d.NameSource + ")"
	}
	addField("Имя", name, styleText)
	addField("MAC", d.MAC, styleText)
	addField("Производитель", d.Vendor, styleText)
	addField("Модель", d.Model, styleText)
	addField("Тип (эвристика)", d.Type, styleCyan)
	if d.IsNew {
		lines = append(lines, "  "+styleNew.Render("★ новое устройство — раньше не встречалось"))
	}

	lines = append(lines, "")
	if len(d.Ports) == 0 {
		msg := "Открытых портов среди проверенных нет."
		if d.Alive {
			msg += " Хост при этом отвечает в сети (ICMP-ping, TCP RST, mDNS/SSDP или NetBIOS) — значит, его сервисы закрыты фаерволом или работают на других портах."
		}
		// Переносим текст по словам под ширину экрана.
		for _, ch := range wrapPlain(msg, w-2) {
			lines = append(lines, "  "+styleDim.Render(ch))
		}
		return lines
	}

	d.SortPorts()
	lines = append(lines, "  "+styleAccent.Render(fmt.Sprintf("Открытые порты (%d):", len(d.Ports))))
	for _, p := range d.Ports {
		line := "  " + styleCyan.Render(fmt.Sprintf("%5d/tcp", p.Number)) + "  " + styleText.Render(p.Service)
		lines = append(lines, line)
		if p.Banner != "" {
			for _, ch := range wrapPlain(p.Banner, w-8) {
				lines = append(lines, "          "+styleText.Render(ch))
			}
		}
		if p.Cert != "" {
			for _, ch := range wrapPlain("TLS: "+p.Cert, w-8) {
				lines = append(lines, "          "+styleDim.Render(ch))
			}
		}
	}
	return lines
}

// contextLine — строка с информацией о сети (используется в заголовках).
func (m *Model) contextLine() string {
	var parts []string
	if m.cfg.SSID != "" {
		parts = append(parts, "Wi-Fi «"+m.cfg.SSID+"»")
	}
	if m.cfg.Iface != "" {
		parts = append(parts, "интерфейс "+m.cfg.Iface)
	}
	if m.cfg.Subnet != "" {
		parts = append(parts, "подсеть "+m.cfg.Subnet)
	}
	return strings.Join(parts, "  ·  ")
}

// ---------------------------------------------------------------------------
// Отрисовка таблицы устройств
// ---------------------------------------------------------------------------

// tableColumns вычисляет ширины колонок под текущую ширину терминала.
// На узком экране (телефон в портрете) часть колонок прячется.
func tableColumns(width int) (showType, showPorts bool, typeW, nameW, portsW int) {
	// 2 — курсор, 15 — IP, 1 — разделитель.
	rest := width - 2 - 15 - 1
	showType = rest >= 24
	showPorts = width >= 78
	if showType {
		typeW = 13 // хватает для «веб-интерфейс» и «техника Apple»
		rest -= typeW + 1
	}
	if showPorts {
		portsW = 18
		rest -= portsW + 1
	}
	nameW = rest
	if nameW < 4 {
		nameW = 4
	}
	return
}

// renderHeaderRow — шапка таблицы (без цветов на колонках, чтобы не пестрило).
func (m *Model) renderHeaderRow() string {
	showType, showPorts, typeW, nameW, portsW := tableColumns(m.width)
	cells := []string{"  " + padCell("IP", 15)}
	if showType {
		cells = append(cells, padCell("Тип", typeW))
	}
	cells = append(cells, padCell("Имя / вендор", nameW))
	if showPorts {
		cells = append(cells, padCell("Порты", portsW))
	}
	return styleDim.Render(strings.Join(cells, " "))
}

// renderRow рисует одну строку таблицы. Для выбранной строки применяется
// фоновая подсветка на всю ширину; новые устройства помечаются звёздочкой.
func renderRow(d *model.Device, selected bool, width int) string {
	fingerprint.Apply(d)
	showType, showPorts, typeW, nameW, portsW := tableColumns(width)

	ipCell := padCell(d.IP, 15)
	typeStr := d.Type
	if typeStr == "" {
		typeStr = "?"
	}
	name := d.Hostname
	if name == "" {
		name = d.Vendor
	}
	if name == "" {
		name = "—"
	}
	ports := d.PortsString()
	if ports == "" {
		ports = "—"
	}

	// Собираем строку из ячеек одинаковой ширины.
	plainCells := make([]string, 0, 4)
	styledCells := make([]string, 0, 4)

	if showType {
		plainCells = append(plainCells, padCell(typeStr, typeW))
		styledCells = append(styledCells, styleCyan.Render(padCell(typeStr, typeW)))
	}
	plainCells = append(plainCells, padCell(name, nameW))
	nameStyle := styleText
	if d.IsNew {
		nameStyle = styleNew
	}
	styledCells = append(styledCells, nameStyle.Render(padCell(name, nameW)))
	if showPorts {
		plainCells = append(plainCells, padCell(ports, portsW))
		styledCells = append(styledCells, styleDim.Render(padCell(ports, portsW)))
	}

	if selected {
		// Выбранная строка: всё одним стилем на всю ширину.
		plain := "▸ " + ipCell + " " + strings.Join(plainCells, " ")
		return styleSel.Render(padCell(plain, width))
	}

	// Новое устройство: жёлтая звёздочка вместо курсора.
	cursor := "  "
	if d.IsNew {
		cursor = styleNew.Render("★ ")
	}
	return cursor + styleText.Render(ipCell) + " " + strings.Join(styledCells, " ")
}

// ---------------------------------------------------------------------------
// Вспомогательные функции
// ---------------------------------------------------------------------------

// progressBar рисует полосу прогресса из закрашенных и пустых блоков.
func progressBar(done, total, width int) string {
	if total <= 0 || width <= 0 {
		return ""
	}
	filled := done * width / total
	if filled > width {
		filled = width
	}
	if filled < 0 {
		filled = 0
	}
	return styleAccent.Render(strings.Repeat("█", filled)) +
		styleDim.Render(strings.Repeat("░", width-filled))
}

// formatDuration показывает длительность коротко: "4.2s".
func formatDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}

// padCell дополняет строку пробелами до ширины w (в терминальных ячейках)
// или обрезает её с многоточием, если она длиннее.
func padCell(s string, w int) string {
	s = truncateWidth(s, w)
	gap := w - lipgloss.Width(s)
	if gap < 0 {
		gap = 0
	}
	return s + strings.Repeat(" ", gap)
}

// truncateWidth обрезает строку до max терминальных ячеек.
// Работает по рунам, потому что липглосс-ширина у кириллицы и эмодзи разная.
func truncateWidth(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= max {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && lipgloss.Width(string(r)) > max-1 {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}

// wrapPlain переносит текст по словам на строки не шире width.
// На вход подаётся «сырой» текст без ANSI-кодов.
func wrapPlain(s string, width int) []string {
	if width < 10 {
		width = 10
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}

	var lines []string
	cur := ""
	for _, word := range words {
		// Слишком длинное слово (баннер без пробелов) режем принудительно.
		for lipgloss.Width(word) > width {
			head, rest := splitByWidth(word, width)
			if cur != "" {
				lines = append(lines, cur)
				cur = ""
			}
			lines = append(lines, head)
			word = rest
		}
		switch {
		case cur == "":
			cur = word
		case lipgloss.Width(cur)+1+lipgloss.Width(word) <= width:
			cur += " " + word
		default:
			lines = append(lines, cur)
			cur = word
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	if len(lines) == 0 {
		lines = []string{""}
	}
	return lines
}

// splitByWidth отрезает от строки начало, помещающееся в max ячеек,
// и возвращает (голова, остаток).
func splitByWidth(s string, max int) (head, rest string) {
	r := []rune(s)
	i, w := 0, 0
	for i < len(r) {
		cw := lipgloss.Width(string(r[i]))
		if w+cw > max {
			break
		}
		w += cw
		i++
	}
	if i == 0 {
		i = 1 // хотя бы один символ, иначе цикл в wrapPlain не продвинется
	}
	return string(r[:i]), string(r[i:])
}
