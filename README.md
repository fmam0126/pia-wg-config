# pia-wg-config

A WireGuard config generator for Private Internet Access.

This is a fork of [kylegrantlucas/pia-wg-config](https://github.com/kylegrantlucas/pia-wg-config), updated to use the latest PIA server lists.

## Installation

Requires Go 1.21 or newer.

```sh
go install github.com/fmam0126/pia-wg-config@latest
```

The binary is installed to `$(go env GOPATH)/bin`. Make sure that directory is on your `PATH`.

## Usage

```sh
pia-wg-config -o wg0.conf USERNAME PASSWORD
```

You can now use `wg0.conf` to connect using your favorite WireGuard client.

Flags go before the username and password.

| Flag | Description |
| --- | --- |
| `--outfile`, `-o` | File to write the config to. Without it, the config is printed to the terminal. |
| `--region`, `-r` | PIA region to connect to. Defaults to `ca_toronto`, which supports port forwarding. |
| `--server`, `-s` | Add the common name of the WireGuard server that accepted the key to the config. |
| `--port-forwarding`, `-p` | Only use servers that support port forwarding. Not tested against edge cases, so a region without port forwarding may cause a failure. |
| `--verbose`, `-v` | Print verbose output. |

`--server` and `--port-forwarding` are useful when using the config with Gluetun for port forwarding.

## Background

Based on the [manual-connections](https://github.com/pia-foss/manual-connections) scripts provided FOSS by Private Internet Access.

Golang was chosen to provide stability and portability to the scripts.

`pia-wg-config` is entirely self-contained and does not require any external files.
