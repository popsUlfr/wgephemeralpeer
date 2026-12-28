package wgephemeralpeer

import (
	"fmt"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type configLine struct {
	text string
	eol  string
}

type wgConfig struct {
	lines            []configLine
	privateKeyLine   int
	privateKey       wgtypes.Key
	presharedKeyLine int
	peerInsertAfter  int
}

// UpgradeConfig reads a WireGuard config, registers an ephemeral peer using
// its PrivateKey as the parent key, and returns the config rewritten with the
// ephemeral private key and derived preshared key.
func UpgradeConfig(in []byte, opts ...Option) ([]byte, error) {
	cfg, err := parseConfig(in)
	if err != nil {
		return nil, err
	}

	parentPublicKey := cfg.privateKey.PublicKey()

	ep, err := newEP(opts...)
	if err != nil {
		return nil, err
	}

	ephemeralPrivateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	ephemeralPublicKey := ephemeralPrivateKey.PublicKey()

	psk, err := ep.register(&parentPublicKey, &ephemeralPublicKey)
	if err != nil {
		return nil, err
	}

	return cfg.rewrite(&ephemeralPrivateKey, psk), nil
}

func parseConfig(in []byte) (*wgConfig, error) {
	const (
		sectionNone = iota
		sectionInterface
		sectionPeer
		sectionOther
	)

	cfg := &wgConfig{
		lines:            splitConfigLines(in),
		privateKeyLine:   -1,
		presharedKeyLine: -1,
		peerInsertAfter:  -1,
	}

	section := sectionNone
	interfaceCount := 0
	peerCount := 0

	for i, line := range cfg.lines {
		trimmed := strings.TrimSpace(line.text)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			name := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			switch {
			case strings.EqualFold(name, "Interface"):
				interfaceCount++
				if interfaceCount > 1 {
					return nil, fmt.Errorf("%w: expected exactly one [Interface] section", ErrInvalidConfig)
				}
				section = sectionInterface
			case strings.EqualFold(name, "Peer"):
				peerCount++
				if peerCount > 1 {
					return nil, fmt.Errorf("%w: expected exactly one [Peer] section", ErrInvalidNumberOfPeers)
				}
				section = sectionPeer
				cfg.peerInsertAfter = i
			default:
				section = sectionOther
			}
			continue
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if section == sectionPeer {
			cfg.peerInsertAfter = i
		}

		eq := strings.IndexByte(line.text, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line.text[:eq])
		value := strings.TrimSpace(line.text[eq+1:])

		switch {
		case section == sectionInterface && strings.EqualFold(key, "PrivateKey"):
			if cfg.privateKeyLine >= 0 {
				return nil, fmt.Errorf("%w: duplicate PrivateKey", ErrInvalidConfig)
			}
			privateKey, err := wgtypes.ParseKey(value)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid PrivateKey: %v", ErrInvalidConfig, err)
			}
			if privateKey == (wgtypes.Key{}) {
				return nil, fmt.Errorf("%w: empty PrivateKey", ErrInvalidConfig)
			}
			cfg.privateKey = privateKey
			cfg.privateKeyLine = i
		case section == sectionPeer && strings.EqualFold(key, "PresharedKey"):
			if cfg.presharedKeyLine >= 0 {
				return nil, fmt.Errorf("%w: duplicate PresharedKey", ErrInvalidConfig)
			}
			cfg.presharedKeyLine = i
		}
	}

	if interfaceCount != 1 {
		return nil, fmt.Errorf("%w: missing [Interface] section", ErrInvalidConfig)
	}
	if peerCount != 1 {
		return nil, fmt.Errorf("%w: missing [Peer] section", ErrInvalidNumberOfPeers)
	}
	if cfg.privateKeyLine < 0 {
		return nil, fmt.Errorf("%w: missing PrivateKey", ErrInvalidConfig)
	}

	return cfg, nil
}

func (cfg *wgConfig) rewrite(ephemeralPrivateKey, psk *wgtypes.Key) []byte {
	lines := append([]configLine(nil), cfg.lines...)
	lines[cfg.privateKeyLine].text = "PrivateKey = " + ephemeralPrivateKey.String()

	if psk != nil {
		text := "PresharedKey = " + psk.String()
		if cfg.presharedKeyLine >= 0 {
			lines[cfg.presharedKeyLine].text = text
		} else {
			eol := detectEOL(lines)
			anchor := cfg.peerInsertAfter
			inserted := configLine{text: text, eol: eol}
			if lines[anchor].eol == "" {
				lines[anchor].eol = eol
				inserted.eol = ""
			}
			newLines := make([]configLine, 0, len(lines)+1)
			newLines = append(newLines, lines[:anchor+1]...)
			newLines = append(newLines, inserted)
			newLines = append(newLines, lines[anchor+1:]...)
			lines = newLines
		}
	} else if cfg.presharedKeyLine >= 0 {
		idx := cfg.presharedKeyLine
		lines = append(lines[:idx], lines[idx+1:]...)
	}

	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line.text)
		b.WriteString(line.eol)
	}
	return []byte(b.String())
}

func splitConfigLines(in []byte) []configLine {
	s := string(in)
	var lines []configLine
	for len(s) > 0 {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			lines = append(lines, configLine{text: s})
			break
		}
		raw := s[:i]
		eol := "\n"
		if strings.HasSuffix(raw, "\r") {
			raw = strings.TrimSuffix(raw, "\r")
			eol = "\r\n"
		}
		lines = append(lines, configLine{text: raw, eol: eol})
		s = s[i+1:]
	}
	return lines
}

func detectEOL(lines []configLine) string {
	for _, line := range lines {
		if line.eol != "" {
			return line.eol
		}
	}
	return "\n"
}
