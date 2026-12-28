//go:build !wgconfonly && !android

package wgephemeralpeer

import "golang.zx2c4.com/wireguard/wgctrl/wgtypes"

// Connect accepts a WireGuard interface name and a set of options and attempts
// to establish an ephemeral peer by using the information that is configured
// on the device. This function requires root privileges to work.
func Connect(iface string, opts ...Option) error {
	ep, err := newEP(opts...)
	if err != nil {
		return err
	}

	// Get the public key of the private key that is configured on the
	// WireGuard device.
	publicKey, err := ep.getPublicKey(iface)
	if err != nil {
		return err
	}

	// Generate new ephemeral peer private and public WireGuard keys.
	ephemeralPrivateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	ephemeralPublicKey := ephemeralPrivateKey.PublicKey()

	// Register the ephemeral peer on the Mullvad relay. A PSK will be
	// returned if that is desired.
	psk, err := ep.register(publicKey, &ephemeralPublicKey)
	if err != nil {
		return err
	}

	// Update the WireGuard device with the ephemeral private key and PSK.
	return ep.updateConfiguration(iface, &ephemeralPrivateKey, psk)
}
