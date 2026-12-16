# ppwg

Run a shell or command through a WireGuard tunnel without root. ppwg creates an unprivileged user + network namespace, brings up a userspace WireGuard interface inside it, and drops you into a shell where all traffic goes through the tunnel. The rest of the system is untouched.

This tool makes it quick to set up a VPN connection for a single process, without writing a series of ip rule commands by hand. Several connections can also run at once in separate terminals, even when their address ranges overlap, which standard WireGuard handles poorly by default. Because the host's network configuration is never changed, there's also much less risk of breaking the system's networking while getting a VPN working.

## Requirements

- Linux with unprivileged user namespaces enabled
- Either a TUN or veth virtual network interface
- Go 1.26+ (Optional if using prebuilt binary)
- At least one functional wireguard .conf file to use
- Internet connection

## Install

```sh
git clone https://github.com/tillay/ppwg
cd ppwg
go build
```

Optionally move the binary somewhere on your `PATH`:

```sh
sudo mv ppwg /usr/local/bin/
```

## Usage

```
ppwg [-sS] <wg.conf|dir> [-c command]
```

- `-s` hides all of ppwg's messages, including warnings and errors
- `-S` used with `-s` (`-sS`) still shows errors, like in curl
- `-c` runs a command instead of an interactive shell
- Give a path to a wireguard conf file or directory containing at least one .conf file as an argument. If a directory is provided with multiple .conf files, ppwg will choose one at random.
- Exit the shell with the `exit` command to close the tunnel. If using `-c` it will autoexit when the command finishes, or you can CTRL+C it to end it early and the tunnel will close automatically. 


### Examples

Open a shell through the tunnel:

```sh
ppwg myvpn.conf
```

Run a single command:

```sh
ppwg myvpn.conf -c "curl ifconfig.me"
```

Pick a random `.conf` from a directory and open a shell:

```sh
ppwg ~/vpn-configs/
```

### Wireguard 

This uses a standard Wireguard config with one `[Interface]` section and one or more `[Peer]` sections:

```
[Interface]
  Required: PrivateKey, Address
  Optional: DNS, MTU
  
[Peer]
  Required: PublicKey, Endpoint, AllowedIPs
  Optional: PresharedKey, PersistentKeepalive
```

Note: `wg-quick` keys like `PostUp`, `Table` and `ListenPort` are not supported. It will warn if it sees any unexpected keys. 

## Troubleshooting

`Unprivileged user namespaces may be disabled on this system` means your kernel or AppArmor is blocking them. This can sometimes be fixed with:

```sh
sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0
```
