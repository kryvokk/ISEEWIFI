package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
)

// TestWrapPlain проверяет перенос по словам и принудительную резку
// слишком длинного «слова» (например, баннера без пробелов).
func TestWrapPlain(t *testing.T) {
	lines := wrapPlain("один два три четыре пять", 12)
	if len(lines) != 2 || lines[0] != "один два три" || lines[1] != "четыре пять" {
		t.Fatalf("неожиданный перенос: %q", lines)
	}
	for _, l := range lines {
		if lipgloss.Width(l) > 12 {
			t.Errorf("строка %q шире 12 колонок", l)
		}
	}

	long := wrapPlain("abcdefghijklmnopqrstuvwxyz", 10)
	if strings.Join(long, "") != "abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("длинное слово потерялось при резке: %q", long)
	}
	for _, l := range long {
		if lipgloss.Width(l) > 10 {
			t.Errorf("строка %q шире 10 колонок", l)
		}
	}
}

// TestTruncateWidth проверяет обрезку с учётом ширины символов (кириллица).
func TestTruncateWidth(t *testing.T) {
	if got := truncateWidth("веб-интерфейс", 13); got != "веб-интерфейс" {
		t.Errorf("строка должна помещаться целиком, получили %q", got)
	}
	got := truncateWidth("веб-интерфейс", 5)
	if lipgloss.Width(got) > 5 {
		t.Errorf("после обрезки ширина %d > 5 (%q)", lipgloss.Width(got), got)
	}
}

// TestTableColumns проверяет адаптацию колонок под ширину экрана:
// на узком экране колонка портов прячется, на широком — показывается.
func TestTableColumns(t *testing.T) {
	showType, showPorts, _, nameW, _ := tableColumns(40)
	if showType || showPorts {
		t.Errorf("на ширине 40 колонки Тип/Порты должны быть скрыты")
	}
	if nameW < 4 {
		t.Errorf("имя не должно схлопываться: nameW=%d", nameW)
	}

	showType, showPorts, _, nameW, _ = tableColumns(80)
	if !showType || !showPorts {
		t.Errorf("на ширине 80 должны быть видны все колонки")
	}
	if nameW < 10 {
		t.Errorf("на ширине 80 колонка имени слишком узкая: %d", nameW)
	}
}
