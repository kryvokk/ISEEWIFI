// Пакет logo печатает ASCII-логотип программы при запуске.
package logo

import (
	"fmt"
	"io"

	"github.com/charmbracelet/lipgloss"
)

// Art — логотип «LEET WAVE».
// Важно: art хранится как есть, без изменения пробелов:
// raw-строка (обратные кавычки) сохраняет все отступы и пробелы.
const Art = `██▓     ██████ ▓█████ ▓█████     █     █░ ██▓  █████▒██▓
▓██▒   ▒██    ▒ ▓█   ▀ ▓█   ▀    ▓█░ █ ░█░▓██▒▓██   ▒▓██▒
▒██▒   ░ ▓██▄   ▒███   ▒███      ▒█░ █ ░█ ▒██▒▒████ ░▒██▒
░██░     ▒   ██▒▒▓█  ▄ ▒▓█  ▄    ░█░ █ ░█ ░██░░▓█▒  ░░██░
░██░   ▒██████▒▒░▒████▒░▒████▒   ░░██▒██▓ ░██░░▒█░   ░██░
░▓     ▒ ▒▓▒ ▒ ░░░ ▒░ ░░░ ▒░ ░   ░ ▓░▒ ▒  ░▓   ▒ ░   ░▓  
 ▒ ░   ░ ░▒  ░ ░ ░ ░  ░ ░ ░  ░     ▒ ░ ░   ▒ ░ ░      ▒ ░
 ▒ ░   ░  ░  ░     ░      ░        ░   ░   ▒ ░ ░ ░    ▒ ░
 ░           ░     ░  ░   ░  ░       ░     ░          ░ `

// Subtitle — подпись под логотипом.
const Subtitle = "lantern · разведчик локальной сети · Termux / Go"

var (
	// Неоново-зелёный цвет логотипа в духе «хакерской» консоли.
	artStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#00FF9F")).
			Bold(true)
	// Подзаголовок — тем же цветом, но приглушённым.
	subStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#3FA37A"))
)

// Print печатает логотип и подзаголовок в переданный поток.
// Поток вынесен параметром, чтобы в режиме -no-tui печатать в stderr
// и не ломать машиночитаемый JSON в stdout.
func Print(w io.Writer) {
	fmt.Fprintln(w, artStyle.Render(Art))
	fmt.Fprintln(w, subStyle.Render("  "+Subtitle))
	fmt.Fprintln(w)
}
