package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultConfigOut(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"wg0.conf", "wg0-pq.conf"},
		{"/tmp/wg0.conf", "/tmp/wg0-pq.conf"},
		{"/tmp/wg0.CONF", "/tmp/wg0-pq.conf"},
		{"/tmp/wg0", "/tmp/wg0-pq.conf"},
		{"/tmp/wg0.txt", "/tmp/wg0.txt-pq.conf"},
		{"/tmp/wg0-pq.conf", "/tmp/wg0-pq-pq.conf"},
	}

	for _, tt := range tests {
		if got := defaultConfigOut(tt.in); got != tt.want {
			t.Errorf("defaultConfigOut(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestUpgradeConfigRejectsSameFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wg0.conf")
	if err := os.WriteFile(path, []byte("[Interface]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := upgradeConfig(path, path, nil); err == nil {
		t.Fatal("expected error for identical input and output paths")
	}
}

func TestWriteConfigAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wg0-pq.conf")
	want := []byte("[Interface]\n")

	if err := writeConfigAtomic(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
