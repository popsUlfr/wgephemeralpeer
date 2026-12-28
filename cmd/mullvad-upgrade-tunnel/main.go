package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/mullvad/wgephemeralpeer"
	"github.com/mullvad/wgephemeralpeer/internal/args"
)

var VERSION string

func main() {
	iface := flag.String("wg-interface", "", "wireguard interface")
	confIn := flag.String("wg-conf-in", "", "wireguard config to read")
	confOut := flag.String("wg-conf-out", "", "output wireguard config (default: <input>-pq.conf)")
	kem := flag.String("kem", "cme-mlkem", "key encapsulation methods to use when negotiating psk")
	version := flag.Bool("version", false, "display version and exit")
	apiAddr := flag.String("api-address", wgephemeralpeer.DefaultAPIAddress.String(), "the address used to connect to the gRPC API")
	flag.Parse()

	if *version {
		fmt.Fprintf(
			os.Stdout,
			"%s version %s %s/%s\n",
			os.Args[0], VERSION, runtime.GOOS, runtime.GOARCH,
		)
		os.Exit(0)
	}

	configMode := *confIn != "" || *confOut != ""
	if *iface != "" && configMode {
		fmt.Fprintf(os.Stderr, "usage: %s -wg-interface <interface> | -wg-conf-in <config> [-wg-conf-out <output>]\n", os.Args[0])
		os.Exit(1)
	}
	if *confOut != "" && *confIn == "" {
		fmt.Fprintf(os.Stderr, "-wg-conf-out requires -wg-conf-in\n")
		os.Exit(1)
	}
	if *iface == "" && *confIn == "" {
		fmt.Fprintf(os.Stderr, "usage: %s -wg-interface <interface> | -wg-conf-in <config> [-wg-conf-out <output>]\n", os.Args[0])
		os.Exit(1)
	}

	options, err := args.ParseKem(*kem)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unable to parse kem, %v\n", err)
		os.Exit(1)
	}

	ap, err := netip.ParseAddrPort(*apiAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "unable to parse api-address, %v\n", err)
		os.Exit(1)
	}
	options = append(options, wgephemeralpeer.WithAPIAddress(ap))

	if *confIn != "" {
		if *confOut == "" {
			*confOut = defaultConfigOut(*confIn)
		}
		if err := upgradeConfig(*confIn, *confOut, options); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				fmt.Fprintf(os.Stderr, "unable to connect to relay, ensure you are able to connect to %v over TCP\n", ap)
			} else {
				fmt.Fprintf(os.Stderr, "unable to upgrade config, %v\n", err)
			}
			os.Exit(1)
		}
		return
	}

	if err := wgephemeralpeer.Connect(*iface, options...); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintf(os.Stderr, "unable to connect to relay, ensure you are able to connect to %v over TCP\n", ap)
		} else {
			fmt.Fprintf(os.Stderr, "unable to connect ephemeral peer, %v\n", err)
		}
		os.Exit(1)
	}
}

func defaultConfigOut(in string) string {
	const suffix = ".conf"
	if len(in) >= len(suffix) && strings.EqualFold(in[len(in)-len(suffix):], suffix) {
		return in[:len(in)-len(suffix)] + "-pq.conf"
	}
	return in + "-pq.conf"
}

func upgradeConfig(inPath, outPath string, options []wgephemeralpeer.Option) error {
	inInfo, err := os.Stat(inPath)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	if outInfo, err := os.Stat(outPath); err == nil {
		if os.SameFile(inInfo, outInfo) {
			return errors.New("input and output config are the same file")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat output config: %w", err)
	}
	if filepath.Clean(inPath) == filepath.Clean(outPath) {
		return errors.New("input and output config are the same file")
	}

	in, err := os.ReadFile(inPath)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}

	out, err := wgephemeralpeer.UpgradeConfig(in, options...)
	if err != nil {
		return err
	}

	if err := writeConfigAtomic(outPath, out); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", outPath)
	return nil
}

func writeConfigAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".wgconf-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		if runtime.GOOS == "windows" {
			if removeErr := os.Remove(path); removeErr == nil || os.IsNotExist(removeErr) {
				if renameErr := os.Rename(tmpName, path); renameErr == nil {
					return nil
				}
			}
		}
		return err
	}
	return nil
}
