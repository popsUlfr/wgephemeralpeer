# wgephemeralpeer

This repository contains a library that can be used to negotiate ephemeral
peers. It is a fork of
[Mullvad's wgephemeralpeer](https://github.com/mullvad/wgephemeralpeer) intended
for personal, self-hosted WireGuard deployments while remaining compatible with
Mullvad's service.

Additionally, there is a small utility called `wgephemeralpeer-upgrade-tunnel`,
designed to be used in conjunction with `wg-quick` for establishing
post-quantum-secure WireGuard tunnels. Its server counterpart is
[wgephemeralpeer-server](https://github.com/popsUlfr/wgephemeralpeer-server).

## Installation instructions

1. Download the appropriate release of `wgephemeralpeer-upgrade-tunnel` tool from
   `https://github.com/popsUlfr/wgephemeralpeer/releases`. Alternatively, to
   build from source, see the following section.
2. Prepare a WireGuard configuration file for your own server, using
   [wgephemeralpeer-server](https://github.com/popsUlfr/wgephemeralpeer-server)
   as the server counterpart.
3. Open the configuration file and locate the `[Interface]` section. Add
   `PostUp = wgephemeralpeer-upgrade-tunnel -wg-interface %i -api-address <server tunnel address>:1337`
   at the end of the section.

When using Mullvad, the default API address (`10.64.0.1:1337`) works and
`-api-address` can be omitted.

Your configuration file should now look something like this:

```
[Interface]
PrivateKey = <redacted>
Address = 10.66.66.2/32,fd00::2/128
DNS = 10.66.66.1
PostUp = wgephemeralpeer-upgrade-tunnel -wg-interface %i -api-address 10.66.66.1:1337

[Peer]
PublicKey = <server public key>
AllowedIPs = 0.0.0.0/0,::0/0
Endpoint = <server endpoint>:51820
```

You can now use `wg-quick` to start and stop your tunnel as usual by running
`wg-quick up <config>` and `wg-quick down <config>` respectively.

When executing `wg`, you should be able to see a `preshared key: (hidden)`
line underneath the peer section, indicating that a PSK has been successfully
configured for your tunnel.

### Build from source

To build wgephemeralpeer-upgrade-tunnel from source, run `make` in the repository. This requires git, go
and make. Note that the result may depend on the go-version you have installed. Alternatively, if
git, make and podman are installed you can also use the release targets to build reproducibly, in a
container.

**Note for OpenWrt users:** For building directly on the device, make sure to build a version
supported by the installed go version. wgephemeralpeer-upgrade-tunnel v1.0.7 can be built on OpenWrt
25.12.6 if golang 1.26.12 is installed.

### macOS

The WireGuard client available in the App Store unfortunately does not support
`PostUp`. If you would like to use `wgephemeralpeer-upgrade-tunnel`, you can instead
install WireGuard with [Homebrew](https://brew.sh/) and follow the
configuration instructions provided from above.

### Windows

`PostUp` is disabled by default in Windows. To enable `PostUp`, you need to
modify the registry using the following command `reg add HKLM\Software\WireGuard /v DangerousScriptExecution /t REG_DWORD /d 1 /f`.

For more information, you can refer to [this link](https://git.zx2c4.com/wireguard-windows/about/docs/adminregistry.md).

In Windows, the `%i` parameter is referred to as `%WIREGUARD_TUNNEL_NAME%`. Therefore,
the command should be updated as follows:

`PostUp = wgephemeralpeer-upgrade-tunnel -wg-interface %WIREGUARD_TUNNEL_NAME%`

### SaveConfig

`wg-quick` offers a `SaveConfig` option. If set to `true`, the configuration
is saved from the current state of the interface upon shutdown. However,
please note that this option cannot be used in conjunction with
`wgephemeralpeer-upgrade-tunnel`. When negotiating a PSK, you will use an ephemeral
peer that is only temporarily valid and accepted on the VPN relay. Thus, using
`SaveConfig` will replace your regular configuration with the ephemeral peer,
and subsequent attempts to establish a tunnel will fail.

## Key Encapsulation Methods

By setting the `-kem <kem>` flag, you can use one of the following key
encapsulation methods when negotiating the preshared key. The default value is
`cme-mlkem`.

- cme (Classic McEliece 460896 Round3)
- mlkem (ML-KEM-1024)
- cme-mlkem (Classic McEliece 460896 Round3 + ML-KEM-1024)
- mlkem-cme (ML-KEM-1024 + Classic McEliece 460896 Round3)

Obsolete methods that are still supported:

- cme-kyber (Classic McEliece 460896 Round3 + Kyber1024)
- kyber (Kyber1024)
- kyber-cme (Kyber1024 + Classic McEliece 460896 Round3)
