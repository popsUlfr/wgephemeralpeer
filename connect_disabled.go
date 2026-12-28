//go:build wgconfonly || android

package wgephemeralpeer

import "errors"

var errInterfaceModeUnavailable = errors.New("live WireGuard interface mode is not available in this build")

// Connect is unavailable in config-only builds.
func Connect(_ string, _ ...Option) error {
	return errInterfaceModeUnavailable
}
