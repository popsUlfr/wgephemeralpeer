package wgephemeralpeer

import (
	"errors"
	"net/netip"

	"github.com/cloudflare/circl/kem"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var (
	ErrMissingKEMs          = errors.New("missing KEMs")
	ErrInvalidNumberOfPeers = errors.New("invalid number of peers")
	ErrInvalidConfig        = errors.New("invalid config")
	DefaultAPIAddress       = netip.AddrPortFrom(
		netip.AddrFrom4([4]byte{10, 64, 0, 1}), 1337)
)

type ephemeralPeer struct {
	kemSchemes []kem.Scheme
	kems       []pqkem
	apiAddress netip.AddrPort
}

func newEP(opts ...Option) (*ephemeralPeer, error) {
	ep := &ephemeralPeer{apiAddress: DefaultAPIAddress}

	for _, opt := range opts {
		opt(ep)
	}

	if len(ep.kemSchemes) == 0 {
		return nil, ErrMissingKEMs
	}

	if err := ep.initPQ(); err != nil {
		return nil, err
	}

	return ep, nil
}

// Register takes the public key, ephemeral public key and a set of options and
// submits them to the gRPC API which registers the ephemeral peer as a child
// of the public key. If a PSK is requested it will be returned.
func Register(publicKey, ephemeralPublicKey *wgtypes.Key, opts ...Option) (*wgtypes.Key, error) {
	ep, err := newEP(opts...)
	if err != nil {
		return nil, err
	}

	return ep.register(publicKey, ephemeralPublicKey)
}
