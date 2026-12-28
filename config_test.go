package wgephemeralpeer

import (
	"errors"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func testKey(t *testing.T) wgtypes.Key {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestRewriteConfigAddsPresharedKey(t *testing.T) {
	staticKey := testKey(t)
	peerKey := testKey(t)
	ephemeralKey := testKey(t)
	psk := testKey(t)

	in := strings.Join([]string{
		"# tunnel",
		"[Interface]",
		"PrivateKey = " + staticKey.String(),
		"Address = 10.0.0.2/32",
		"",
		"[Peer]",
		"PublicKey = " + peerKey.String(),
		"AllowedIPs = 0.0.0.0/0",
		"# keep me",
		"",
	}, "\n")

	cfg, err := parseConfig([]byte(in))
	if err != nil {
		t.Fatal(err)
	}

	got := string(cfg.rewrite(&ephemeralKey, &psk))
	want := strings.Join([]string{
		"# tunnel",
		"[Interface]",
		"PrivateKey = " + ephemeralKey.String(),
		"Address = 10.0.0.2/32",
		"",
		"[Peer]",
		"PublicKey = " + peerKey.String(),
		"AllowedIPs = 0.0.0.0/0",
		"PresharedKey = " + psk.String(),
		"# keep me",
		"",
	}, "\n")

	if got != want {
		t.Fatalf("unexpected config:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestRewriteConfigReplacesPresharedKeyCRLF(t *testing.T) {
	staticKey := testKey(t)
	peerKey := testKey(t)
	ephemeralKey := testKey(t)
	oldPSK := testKey(t)
	psk := testKey(t)

	in := strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + staticKey.String(),
		"[Peer]",
		"PublicKey = " + peerKey.String(),
		"PresharedKey = " + oldPSK.String(),
		"AllowedIPs = 0.0.0.0/0",
		"",
	}, "\r\n")

	cfg, err := parseConfig([]byte(in))
	if err != nil {
		t.Fatal(err)
	}

	got := string(cfg.rewrite(&ephemeralKey, &psk))
	want := strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + ephemeralKey.String(),
		"[Peer]",
		"PublicKey = " + peerKey.String(),
		"PresharedKey = " + psk.String(),
		"AllowedIPs = 0.0.0.0/0",
		"",
	}, "\r\n")

	if got != want {
		t.Fatalf("unexpected config:\n--- got ---\n%q\n--- want ---\n%q", got, want)
	}
}

func TestRewriteConfigRemovesPresharedKeyWithoutPSK(t *testing.T) {
	staticKey := testKey(t)
	peerKey := testKey(t)
	ephemeralKey := testKey(t)
	psk := testKey(t)

	in := strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + staticKey.String(),
		"[Peer]",
		"PublicKey = " + peerKey.String(),
		"PresharedKey = " + psk.String(),
		"AllowedIPs = 0.0.0.0/0",
		"",
	}, "\n")

	cfg, err := parseConfig([]byte(in))
	if err != nil {
		t.Fatal(err)
	}

	got := string(cfg.rewrite(&ephemeralKey, nil))
	want := strings.Join([]string{
		"[Interface]",
		"PrivateKey = " + ephemeralKey.String(),
		"[Peer]",
		"PublicKey = " + peerKey.String(),
		"AllowedIPs = 0.0.0.0/0",
		"",
	}, "\n")

	if got != want {
		t.Fatalf("unexpected config:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}

func TestRewriteConfigNoTrailingNewline(t *testing.T) {
	staticKey := testKey(t)
	peerKey := testKey(t)
	ephemeralKey := testKey(t)
	psk := testKey(t)

	in := "[Interface]\nPrivateKey = " + staticKey.String() +
		"\n[Peer]\nPublicKey = " + peerKey.String()

	cfg, err := parseConfig([]byte(in))
	if err != nil {
		t.Fatal(err)
	}

	got := string(cfg.rewrite(&ephemeralKey, &psk))
	want := "[Interface]\nPrivateKey = " + ephemeralKey.String() +
		"\n[Peer]\nPublicKey = " + peerKey.String() +
		"\nPresharedKey = " + psk.String()

	if got != want {
		t.Fatalf("unexpected config:\n--- got ---\n%q\n--- want ---\n%q", got, want)
	}
}

func TestParseConfigErrors(t *testing.T) {
	validKey := testKey(t).String()
	zeroKey := (wgtypes.Key{}).String()

	tests := []struct {
		name string
		in   string
		err  error
	}{
		{
			name: "missing interface",
			in:   "[Peer]\nPublicKey = " + validKey + "\n",
			err:  ErrInvalidConfig,
		},
		{
			name: "missing peer",
			in:   "[Interface]\nPrivateKey = " + validKey + "\n",
			err:  ErrInvalidNumberOfPeers,
		},
		{
			name: "multiple peers",
			in: "[Interface]\nPrivateKey = " + validKey +
				"\n[Peer]\nPublicKey = " + validKey +
				"\n[Peer]\nPublicKey = " + validKey + "\n",
			err: ErrInvalidNumberOfPeers,
		},
		{
			name: "missing private key",
			in:   "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + validKey + "\n",
			err:  ErrInvalidConfig,
		},
		{
			name: "invalid private key",
			in:   "[Interface]\nPrivateKey = invalid\n[Peer]\nPublicKey = " + validKey + "\n",
			err:  ErrInvalidConfig,
		},
		{
			name: "empty private key",
			in:   "[Interface]\nPrivateKey = " + zeroKey + "\n[Peer]\nPublicKey = " + validKey + "\n",
			err:  ErrInvalidConfig,
		},
		{
			name: "duplicate private key",
			in: "[Interface]\nPrivateKey = " + validKey + "\nPrivateKey = " + validKey +
				"\n[Peer]\nPublicKey = " + validKey + "\n",
			err: ErrInvalidConfig,
		},
		{
			name: "duplicate preshared key",
			in: "[Interface]\nPrivateKey = " + validKey +
				"\n[Peer]\nPublicKey = " + validKey +
				"\nPresharedKey = " + validKey +
				"\nPresharedKey = " + validKey + "\n",
			err: ErrInvalidConfig,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseConfig([]byte(tt.in))
			if !errors.Is(err, tt.err) {
				t.Fatalf("got error %v, want %v", err, tt.err)
			}
		})
	}
}
