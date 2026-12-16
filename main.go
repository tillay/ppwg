package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const ifname, tmpName, envName = "wg0", "wg-netns", "WG_NETNS"

// file descriptor of the socket the child uses to talk to the parent
const parentSocketFD = 3

// fake mac address used on both ends of the veth pair
var mac = net.HardwareAddr{2, 0, 0, 0, 0, 1}

const (
	ethHeaderLen         = 14
	ethTypeOffset        = 12
	ethtoolSetTxChecksum = 0x17
)

var ethTypeIPv4, ethTypeIPv6 = [2]byte{0x08, 0x00}, [2]byte{0x86, 0xdd}

// a network device wireguard can read and write ip packets on, backed by either a tun device or a veth raw socket
type tunFile struct {
	file     *os.File
	mtu      int
	events   chan tun.Event
	ethernet bool // set when backed by veth, whose packets carry an ethernet header
}

// required by wireguard's tun.Device interface
func (t *tunFile) File() *os.File           { return t.file }
func (t *tunFile) MTU() (int, error)        { return t.mtu, nil }
func (t *tunFile) Name() (string, error)    { return ifname, nil }
func (t *tunFile) Events() <-chan tun.Event { return t.events }
func (t *tunFile) BatchSize() int           { return 1 }
func (t *tunFile) Close() error             { close(t.events); return t.file.Close() }

// reads one ip packet, dropping the ethernet header and any non-ip frames on veth
func (t *tunFile) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	buf, headerLen := bufs[0], 0
	if t.ethernet {
		headerLen = ethHeaderLen
	}
	for {
		// the ethernet header lands in the space wireguard reserves before each packet
		n, err := t.file.Read(buf[offset-headerLen:])
		if err != nil {
			return 0, err
		}
		ethType := [2]byte{buf[offset-2], buf[offset-1]}
		if headerLen == 0 || n > headerLen && (ethType == ethTypeIPv4 || ethType == ethTypeIPv6) {
			sizes[0] = n - headerLen
			return 1, nil
		}
	}
}

// writes ip packets, adding an ethernet header first on veth
func (t *tunFile) Write(bufs [][]byte, offset int) (int, error) {
	for i, buf := range bufs {
		packet := buf[offset:]
		if t.ethernet {
			packet = buf[offset-ethHeaderLen:]
			copy(packet, mac)
			copy(packet[6:], mac)
			ethType := ethTypeIPv4
			if buf[offset]>>4 == 6 { // ip version field
				ethType = ethTypeIPv6
			}
			copy(packet[ethTypeOffset:], ethType[:])
		}
		if _, err := t.file.Write(packet); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

// set by -s and -S (matching curl's functionality)
var quiet, showErrors bool

const exitFail = 125

func fatalf(format string, a ...any) {
	if !quiet || showErrors {
		fmt.Fprintf(os.Stderr, format+"\n", a...)
	}
	os.Exit(exitFail)
}

// reports a mistake in the command line itself, which is shown even with -s
func usageError(problem string) {
	fmt.Fprintf(os.Stderr, "%sUsage: %s [-sS] <wg.conf|dir> [-c command]\n", problem, os.Args[0])
	os.Exit(exitFail)
}

// returns the most specific reason behind an error, without the wrapping context
func why(err error) string {
	var pathErr *os.PathError
	var syscallErr *os.SyscallError
	var dnsErr *net.DNSError
	var addrErr *net.AddrError
	var ipcErr *device.IPCError
	switch {
	case errors.As(err, &ipcErr) && ipcErr.Unwrap() != nil:
		return why(ipcErr.Unwrap())
	case errors.As(err, &pathErr):
		return pathErr.Err.Error()
	case errors.As(err, &syscallErr):
		return syscallErr.Err.Error()
	case errors.As(err, &dnsErr):
		return dnsErr.Err
	case errors.As(err, &addrErr):
		return addrErr.Err
	}
	return err.Error()
}

func info(color, s string) {
	if !quiet {
		say(color, s)
	}
}

func warn(format string, a ...any) {
	info("33", "Warning: "+fmt.Sprintf(format, a...))
}

// prints a colored message on a clean line
func say(color, s string) {
	pad := ""
	if winsize, err := unix.IoctlGetWinsize(int(os.Stderr.Fd()), unix.TIOCGWINSZ); err == nil && winsize.Col > 0 {
		pad = strings.Repeat(" ", int(winsize.Col)) + "\r"
	}
	fmt.Fprintf(os.Stderr, "%s\x1b[%sm%s\x1b[0m\n", pad, color, s)
}

// converts a base64 wireguard key to the hex form wireguard's config interface expects
func keyToHex(field, b64 string) string {
	key, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(key) != 32 {
		fatalf("Invalid %s: expected a 32-byte base64 key.", field)
	}
	return hex.EncodeToString(key)
}

func splitList(v string) []string {
	var out []string
	for s := range strings.SplitSeq(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// turns a config filename into a valid hostname
func hostname(path string) string {
	h := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, strings.TrimSuffix(filepath.Base(path), ".conf"))
	if len(h) > 63 {
		h = h[:63]
	}
	if h = strings.Trim(h, "-"); h == "" {
		return tmpName
	}
	return h
}

// waits until every peer has completed a handshake
func waitForHandshake(dev *device.Device, peers []string, timeout time.Duration) error {
	for _, hexKey := range peers {
		var pubKey device.NoisePublicKey
		if err := pubKey.FromHex(hexKey); err != nil {
			return err
		}
		if peer := dev.LookupPeer(pubKey); peer != nil {
			peer.SendKeepalive()
		}
	}
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		status, err := dev.IpcGet()
		if err != nil {
			return err
		}
		if strings.Count(status, "last_handshake_time_sec=") == len(peers) && !strings.Contains(status, "last_handshake_time_sec=0\n") {
			return nil
		}
	}
	return fmt.Errorf("no response within %s", timeout)
}

// manually parses a wg-quick style config, returning what the namespace needs plus the config in wireguard's own format (uapi)
func parse(path string) (addrs, dns []string, mtu int, uapi string, peers, routes []string) {
	f, err := os.Open(path)
	must("read "+path, err)
	defer f.Close()
	mtu = 1420
	var ifaceConf, peersConf, peerConf strings.Builder
	section, pubKey, allowedCount := "", "", 0
	finishPeer := func() {
		if section != "peer" {
			return
		}
		n := len(peers) + 1
		if pubKey == "" {
			fatalf("No PublicKey for peer %d in %s.", n, path)
		}
		if allowedCount == 0 {
			fatalf("No AllowedIPs for peer %d in %s.", n, path)
		}
		peers = append(peers, pubKey)
		fmt.Fprintf(&peersConf, "public_key=%s\n%s", pubKey, peerConf.String())
		pubKey, allowedCount = "", 0
		peerConf.Reset()
	}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			finishPeer()
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		switch section + "." + key {
		case "interface.privatekey":
			fmt.Fprintf(&ifaceConf, "private_key=%s\n", keyToHex("PrivateKey", val))
		case "interface.address":
			for _, s := range splitList(val) {
				a, err := netip.ParseAddr(strings.SplitN(s, "/", 2)[0])
				if err != nil {
					fatalf("Invalid Address %q.", s)
				}
				addrs = append(addrs, netip.PrefixFrom(a, a.BitLen()).String())
			}
		case "interface.dns":
			for _, s := range splitList(val) {
				a, err := netip.ParseAddr(s)
				if err != nil {
					warn("Ignoring DNS entry %q in %s, only IP addresses are supported.", s, path)
					continue
				}
				dns = append(dns, a.String())
			}
		case "interface.mtu":
			if mtu, err = strconv.Atoi(val); err != nil {
				fatalf("Invalid MTU %q.", val)
			}
		case "peer.publickey":
			pubKey = keyToHex("PublicKey", val)
		case "peer.presharedkey":
			fmt.Fprintf(&peerConf, "preshared_key=%s\n", keyToHex("PresharedKey", val))
		case "peer.endpoint":
			udpAddr, err := net.ResolveUDPAddr("udp", val)
			if err != nil {
				fatalf("Cannot resolve Endpoint %q: %s.", val, why(err))
			}
			addrPort := udpAddr.AddrPort()
			fmt.Fprintf(&peerConf, "endpoint=%s\n", netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port()))
		case "peer.allowedips":
			for _, s := range splitList(val) {
				prefix, err := netip.ParsePrefix(s)
				if err != nil {
					fatalf("Invalid AllowedIPs %q.", s)
				}
				fmt.Fprintf(&peerConf, "allowed_ip=%s\n", prefix.Masked())
				allowedCount++
				if r := prefix.Masked().String(); !slices.Contains(routes, r) {
					routes = append(routes, r)
				}
			}
		case "peer.persistentkeepalive":
			if val == "off" {
				break
			}
			n, err := strconv.ParseUint(val, 10, 16)
			if err != nil {
				fatalf("Invalid PersistentKeepalive %q.", val)
			}
			fmt.Fprintf(&peerConf, "persistent_keepalive_interval=%d\n", n)
		default:
			warn("Ignoring unsupported key %s in %s.", key, path)
		}
	}
	must("read "+path, scanner.Err())
	finishPeer()
	if len(addrs) == 0 {
		fatalf("No Address in the [Interface] section of %s.", path)
	}
	if len(peers) == 0 {
		fatalf("No [Peer] section in %s.", path)
	}
	if len(dns) == 0 {
		dns = []string{"1.1.1.1"}
	}
	// drop routes for ip versions the interface has no address for
	routes = slices.DeleteFunc(routes, func(r string) bool {
		is4 := netip.MustParsePrefix(r).Addr().Is4()
		return !slices.ContainsFunc(addrs, func(a string) bool { return netip.MustParsePrefix(a).Addr().Is4() == is4 })
	})
	for _, d := range dns {
		a := netip.MustParseAddr(d)
		if !slices.ContainsFunc(routes, func(r string) bool { return netip.MustParsePrefix(r).Contains(a) }) {
			warn("DNS server %s is not routed through the tunnel (check AllowedIPs and Address), so DNS lookups will fail.", d)
		}
	}
	return addrs, dns, mtu, ifaceConf.String() + peersConf.String(), peers, routes
}

func must(what string, err error) {
	if err != nil {
		fatalf("Cannot %s: %s.", what, why(err))
	}
}

func try(what string, err error) {
	if err != nil {
		warn("Cannot %s: %s.", what, why(err))
	}
}

// stands in for sudo and similar commands inside the namespace
const noRootScript = `#!/bin/sh
printf '\033[91mUnable to run %s while inside namespace!\033[0m\n' "${0##*/}" >&2
exit 1
`

// fake the contents of files inside the namespace without changing the real file
func bind(target, data string, mode os.FileMode) error {
	if err := unix.Mount(tmpName, "/tmp", "tmpfs", 0, "mode=0755"); err != nil {
		return err
	}
	defer unix.Unmount("/tmp", unix.MNT_DETACH)
	f := filepath.Join("/tmp", filepath.Base(target))
	if err := os.WriteFile(f, []byte(data), mode); err != nil {
		return err
	}
	if err := os.Chmod(f, mode); err != nil {
		return err
	}
	return unix.Mount(f, target, "", unix.MS_BIND, "")
}

// creates the tun device and returns its file descriptor
func tunfd() (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	ifreq, _ := unix.NewIfreq(ifname)
	ifreq.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifreq); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// creates a veth pair and returns a raw socket on the far end, which then behaves like a tun device
func vethfd(mtu int) (int, error) {
	peer := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: ifname + "p"}}
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: ifname, HardwareAddr: mac}, PeerName: peer.Name, PeerMTU: uint32(mtu)}
	err := netlink.LinkAdd(veth)
	if err == nil {
		err = netlink.LinkSetARPOff(veth)
	}
	if err == nil {
		err = netlink.LinkSetUp(peer)
	}
	if err != nil {
		return -1, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: unix.ETH_P_ALL << 8, Ifindex: peer.Index})
	}
	if err == nil {
		// turn off checksum offload, so packets leave with complete checksums
		ethtoolValue := [2]uint32{ethtoolSetTxChecksum, 0}
		ifreq := struct {
			name [unix.IFNAMSIZ]byte
			data unsafe.Pointer
			_    [16]byte
		}{data: unsafe.Pointer(&ethtoolValue)}
		copy(ifreq.name[:], ifname)
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifreq))); errno != 0 {
			err = errno
		}
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// runs inside the new namespace: sets up networking, hands the device to the parent, then becomes the shell
func child(mtu int, addrs, dns []string, host string, routes []string, run string) {
	try("make mounts private", unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	try("replace /etc/resolv.conf", bind("/etc/resolv.conf", "nameserver "+strings.Join(dns, "\nnameserver ")+"\n", 0o644))
	// make name lookups use only /etc/hosts and the tunnel's dns, skipping local resolvers
	if nsswitch, err := os.ReadFile("/etc/nsswitch.conf"); err == nil {
		lines := strings.Split(string(nsswitch), "\n")
		for i, line := range lines {
			if strings.HasPrefix(line, "hosts:") {
				lines[i] = "hosts: files dns"
			}
		}
		if s := strings.Join(lines, "\n"); s != string(nsswitch) {
			try("replace /etc/nsswitch.conf", bind("/etc/nsswitch.conf", s, 0o644))
		}
	}
	// these won't work inside namespaces, so replace their cryptic errors with a readable one
	if os.Getuid() != 0 {
		for _, name := range []string{"sudo", "su", "doas"} {
			path, err := exec.LookPath(name)
			if err != nil {
				continue
			}
			// skip non-setuid files, since su can be a symlink to a shared binary like busybox
			if fi, err := os.Stat(path); err == nil && fi.Mode()&os.ModeSetuid != 0 {
				try("replace "+path, bind(path, noRootScript, 0o755))
			}
		}
	}
	must("set the hostname", unix.Sethostname([]byte(host)))
	fd, err := tunfd()
	if err != nil {
		fd, err = vethfd(mtu)
	}
	must("create "+ifname, err)
	loopback, err := netlink.LinkByName("lo")
	must("find the loopback interface", err)
	must("bring up the loopback interface", netlink.LinkSetUp(loopback))
	link, err := netlink.LinkByName(ifname)
	must("find "+ifname, err)
	must("set the MTU of "+ifname, netlink.LinkSetMTU(link, mtu))
	must("bring up "+ifname, netlink.LinkSetUp(link))
	for _, a := range addrs {
		addr, err := netlink.ParseAddr(a)
		must("parse address "+a, err)
		addr.Flags = unix.IFA_F_NODAD
		must("add address "+a, netlink.AddrAdd(link, addr))
	}
	for _, r := range routes {
		_, dst, err := net.ParseCIDR(r)
		must("parse route "+r, err)
		must("add a route to "+r, netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK, Dst: dst}))
	}
	// allow ping without root
	gid := strconv.Itoa(os.Getgid())
	try("allow ping without root", os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte(gid+" "+gid), 0))
	// the shell gets no extra capabilities
	must("drop privileges", unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0))
	must("hand "+ifname+" to WireGuard", unix.Sendmsg(parentSocketFD, []byte{0}, unix.UnixRights(fd), nil, 0))
	unix.Close(fd)
	// wait for the parent to say the tunnel is up
	if n, _ := unix.Read(parentSocketFD, make([]byte, 1)); n != 1 {
		os.Exit(exitFail)
	}
	unix.Close(parentSocketFD)
	sh := os.Getenv("SHELL")
	if sh == "" || unix.Access(sh, unix.X_OK) != nil {
		sh = "/bin/sh"
	}
	argv := []string{sh}
	if run != "" {
		argv = append(argv, "-c", run)
	}
	os.Setenv(envName, host)
	must("run "+sh, syscall.Exec(sh, argv, os.Environ()))
}

// returns the name of the tunnel this process is already in, or "" if none
func inTunnel() string {
	if t := os.Getenv(envName); t != "" {
		return t
	}
	mountinfo, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(mountinfo), "\n") {
		if _, fs, ok := strings.Cut(line, " - "); ok && strings.HasPrefix(fs, "tmpfs "+tmpName+" ") {
			h, _ := os.Hostname()
			return h
		}
	}
	return ""
}

func main() {
	// when re-run inside the new namespace, act as the child
	if _, err := unix.GetsockoptInt(parentSocketFD, unix.SOL_SOCKET, unix.SO_TYPE); err == nil && len(os.Args) == 10 && os.Args[1] == "__ns" {
		quiet, showErrors = os.Args[8] == "true", os.Args[9] == "true"
		mtu, _ := strconv.Atoi(os.Args[2])
		child(mtu, strings.Split(os.Args[3], ","), strings.Split(os.Args[4], ","), os.Args[5], splitList(os.Args[6]), os.Args[7])
	}
	var args []string
	run := ""
	for i := 1; i < len(os.Args); i++ {
		switch a := os.Args[i]; {
		case len(a) > 1 && strings.TrimRight(a, "sS") == "-":
			quiet = quiet || strings.Contains(a, "s")
			showErrors = showErrors || strings.Contains(a, "S")
		case a == "-c":
			rest := slices.Clone(os.Args[i+1:])
			// quote each argument so they survive being joined into one shell command
			if len(rest) > 1 {
				for j, r := range rest {
					rest[j] = "'" + strings.ReplaceAll(r, "'", `'\''`) + "'"
				}
			}
			if run = strings.Join(rest, " "); strings.TrimSpace(run) == "" {
				usageError("-c needs a command.\n")
			}
			i = len(os.Args)
		case len(a) > 1 && a[0] == '-':
			usageError("Unknown option " + a + ".\n")
		default:
			args = append(args, a)
		}
	}
	if t := inTunnel(); t != "" {
		s := ", this one will be nested inside it"
		if len(args) != 1 {
			s = ""
		}
		warn("Already inside tunnel %s%s.", t, s)
	}
	if len(args) != 1 {
		usageError("")
	}
	path := args[0]
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		entries, err := os.ReadDir(path)
		must("read "+path, err)
		var confs []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				confs = append(confs, filepath.Join(path, e.Name()))
			}
		}
		if len(confs) == 0 {
			fatalf("No .conf files in %s.", path)
		}
		path = confs[rand.IntN(len(confs))]
		info("36", "Using "+path+".")
	}
	addrs, dns, mtu, uapi, peers, routes := parse(path)
	host := hostname(path)
	sockPair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	must("create a socket pair", err)
	parentSock := sockPair[0]
	childSock := os.NewFile(uintptr(sockPair[1]), "sock")
	// spawn the child inside the namespace with the required capabilities and mappings
	cmd := exec.Command("/proc/self/exe", "__ns", strconv.Itoa(mtu), strings.Join(addrs, ","), strings.Join(dns, ","), host, strings.Join(routes, ","), run, strconv.FormatBool(quiet), strconv.FormatBool(showErrors))
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = os.Stdin, os.Stdout, os.Stderr, []*os.File{childSock}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS | syscall.CLONE_NEWUTS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_NET_ADMIN, unix.CAP_NET_RAW},
		Pdeathsig:   syscall.SIGKILL,
	}
	// keep this thread alive, since the child is killed when it exits
	runtime.LockOSThread()
	if err := cmd.Start(); err != nil {
		if errors.Is(err, syscall.EPERM) {
			fatalf("Cannot create the namespace: %s. Unprivileged user namespaces may be disabled on this system.", why(err))
		}
		fatalf("Cannot create the namespace: %s.", why(err))
	}
	childSock.Close()
	var dev *device.Device
	fail := func(format string, a ...any) {
		if dev != nil {
			dev.Close()
		}
		cmd.Process.Kill()
		cmd.Wait()
		if cmd.ProcessState.ExitCode() == exitFail {
			os.Exit(exitFail)
		}
		fatalf(format, a...)
	}
	// receive the device file descriptor from the child
	ctrlMsg := make([]byte, unix.CmsgSpace(4))
	_, ctrlLen, _, _, err := unix.Recvmsg(parentSock, make([]byte, 1), ctrlMsg, 0)
	if err != nil {
		fail("Namespace setup failed: %s.", why(err))
	}
	msgs, err := unix.ParseSocketControlMessage(ctrlMsg[:ctrlLen])
	var fds []int
	if err == nil && len(msgs) > 0 {
		fds, err = unix.ParseUnixRights(&msgs[0])
	}
	if err != nil || len(fds) == 0 {
		fail("Namespace setup failed: %s was not received.", ifname)
	}
	// a socket means the child fell back to veth
	_, sockoptErr := unix.GetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_TYPE)
	isVeth := sockoptErr == nil
	if err := unix.SetNonblock(fds[0], true); err != nil {
		fail("Cannot set up %s: %s.", ifname, why(err))
	}
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	dev = device.NewDevice(&tunFile{os.NewFile(uintptr(fds[0]), "tun"), mtu, make(chan tun.Event), isVeth}, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(uapi); err != nil {
		fail("Cannot configure WireGuard: %s.", why(err))
	}
	if err := dev.Up(); err != nil {
		fail("Cannot start WireGuard: %s.", why(err))
	}
	info("34", "Connecting...")
	if err := waitForHandshake(dev, peers, 5*time.Second); err != nil {
		fail("Handshake failed: %s.", why(err))
	}
	info("32", "Success! Tunnel up.")
	// ctrl+c and such go to the shell and do not kill the process
	signal.Ignore(os.Interrupt, syscall.SIGQUIT)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sigs {
			cmd.Process.Signal(s)
		}
	}()
	// tell the child to start the shell
	if _, err := unix.Write(parentSock, []byte{1}); err != nil {
		fail("Cannot start the shell: %s.", why(err))
	}
	cmd.Wait()
	dev.Close()
	info("91", "Tunnel "+host+" closed.")
	os.Exit(exitCode(cmd.ProcessState))
}

// returns the exit code a shell would report, including 128+n for death by signal
func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}
