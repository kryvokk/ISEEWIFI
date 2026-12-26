package scan

import (
	"net"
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

// TestUsablePrivateIPv4 проверяет фильтр адресов для запасного определения
// сети в Termux: приватные IPv4 подходят, публичные/loopback/link-local — нет.
func TestUsablePrivateIPv4(t *testing.T) {
	good := []string{"192.168.1.5", "10.0.0.7", "172.16.5.4"}
	for _, s := range good {
		if ip := usablePrivateIPv4(net.ParseIP(s)); ip == nil {
			t.Errorf("адрес %s должен подходить", s)
		}
	}
	bad := []string{"8.8.8.8", "127.0.0.1", "169.254.1.2", "0.0.0.0", "::1", "fe80::1", "", "100.64.0.1"}
	for _, s := range bad {
		if ip := usablePrivateIPv4(net.ParseIP(s)); ip != nil {
			t.Errorf("адрес %q не должен подходить, получили %v", s, ip)
		}
	}
}

// TestTargetsFromIPv4 проверяет запасной путь построения /24 по одному IP:
// 253 цели, свой адрес исключён, крайние .1 и .254 на месте, подпись подсети верная.
func TestTargetsFromIPv4(t *testing.T) {
	ips, iface, subnet, err := targetsFromIPv4(net.ParseIP("192.168.1.5"), "wlan0")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if iface != "wlan0" {
		t.Errorf("iface = %q, хотели wlan0", iface)
	}
	if subnet != "192.168.1.0/24 (192.168.1.5/24)" {
		t.Errorf("subnet = %q", subnet)
	}
	if len(ips) != 253 {
		t.Fatalf("ожидали 253 цели, получили %d", len(ips))
	}
	if ips[0] != "192.168.1.1" || ips[len(ips)-1] != "192.168.1.254" {
		t.Errorf("края диапазона неверные: %s .. %s", ips[0], ips[len(ips)-1])
	}
	for _, ip := range ips {
		if ip == "192.168.1.5" {
			t.Errorf("свой адрес 192.168.1.5 попал в цели")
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
