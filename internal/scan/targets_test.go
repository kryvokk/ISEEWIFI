package scan

import (
	"reflect"
	"testing"
)

// TestParsePorts проверяет разбор списка портов: дубликаты убираются,
// мусор и числа вне диапазона отвергаются.
func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("22, 443, 22, 8080")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	want := []int{22, 443, 8080}
	if !reflect.DeepEqual(ports, want) {
		t.Fatalf("получили %v, хотели %v", ports, want)
	}

	for _, bad := range []string{"", "0", "65536", "abc", "-1"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("для %q ожидали ошибку, но её нет", bad)
		}
	}
}

// TestParseTargets проверяет одиночные адреса, CIDR и защиту от слишком
// больших сетей.
func TestParseTargets(t *testing.T) {
	// /30 — два адреса для хостов (.1 и .2), сеть и broadcast исключены.
	got, err := ParseTargets("192.168.1.0/30")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	want := []string{"192.168.1.1", "192.168.1.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("получили %v, хотели %v", got, want)
	}

	// Дубликаты не должны размножаться.
	got, err = ParseTargets("192.168.1.5, 192.168.1.5")
	if err != nil || len(got) != 1 {
		t.Fatalf("дубликат не убран: %v, err=%v", got, err)
	}

	for _, bad := range []string{"", "999.1.1.1", "192.168.1.0/16", "10.0.0.0/8"} {
		if _, err := ParseTargets(bad); err == nil {
			t.Errorf("для %q ожидали ошибку, но её нет", bad)
		}
	}
}

// TestServiceName проверяет имена служб и запасной вариант "?".
func TestServiceName(t *testing.T) {
	if name := ServiceName(22); name != "ssh" {
		t.Errorf("ServiceName(22) = %q, хотели ssh", name)
	}
	if name := ServiceName(54321); name != "?" {
		t.Errorf("ServiceName(54321) = %q, хотели ?", name)
	}
}
