# pbwg

Run a shell or command through a WireGuard tunnel without root. pbwg creates an unprivileged user + network namespace, brings up a userspace WireGuard interface inside it, and drops you into a shell where all traffic goes through the tunnel. The rest of the system is untouched.

## Requirements

- Linux with unprivileged user namespaces enabled
- Go 1.23+

## Install

```sh
git clone https://github.com/tillay/pbwg
cd pbwg
go build
```

Optionally move the binary somewhere on your `PATH`:

```sh
sudo mv pbwg /usr/local/bin/
```

## Usage

```
pbwg [-s] <wg.conf|dir> [-c command]
```

Open a shell through the tunnel:

```sh
pbwg myvpn.conf
```

Run a single command:

```sh
pbwg myvpn.conf -c "curl ifconfig.me"
```

Pick a random `.conf` from a directory:

```sh
pbwg ~/vpn-configs/
```

- `-s` hides status messages
- `-c` runs a command instead of an interactive shell
- Exit the shell (or let the command finish) to close the tunnel

Uses a standard WireGuard config (`[Interface]` with `PrivateKey`, `Address`, optional `DNS`/`MTU`, and one or more `[Peer]` sections). DNS defaults to `1.1.1.1` if none is set.

## Troubleshooting

`Unprivileged user namespaces may be disabled on this system` means your kernel or AppArmor is blocking them. On Ubuntu-based distros this can be allowed with:

```sh
sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0
```