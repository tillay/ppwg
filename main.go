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

var mac = net.HardwareAddr{2, 0, 0, 0, 0, 1}

type tunFile struct {
	f   *os.File
	mtu int
	ev  chan tun.Event
	eth bool
}

func (t *tunFile) File() *os.File           { return t.f }
func (t *tunFile) MTU() (int, error)        { return t.mtu, nil }
func (t *tunFile) Name() (string, error)    { return ifname, nil }
func (t *tunFile) Events() <-chan tun.Event { return t.ev }
func (t *tunFile) BatchSize() int           { return 1 }
func (t *tunFile) Close() error             { close(t.ev); return t.f.Close() }

func (t *tunFile) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	b, h := bufs[0], 0
	if t.eth {
		h = 14
	}
	for {
		n, err := t.f.Read(b[off-h:])
		if err != nil {
			return 0, err
		}
		if h == 0 || n > h && (b[off-2] == 8 && b[off-1] == 0 || b[off-2] == 0x86 && b[off-1] == 0xdd) {
			sizes[0] = n - h
			return 1, nil
		}
	}
}

func (t *tunFile) Write(bufs [][]byte, off int) (int, error) {
	for i, b := range bufs {
		p := b[off:]
		if t.eth {
			p = b[off-14:]
			copy(p, mac)
			copy(p[6:], mac)
			p[12], p[13] = 8, 0
			if b[off]>>4 == 6 {
				p[12], p[13] = 0x86, 0xdd
			}
		}
		if _, err := t.f.Write(p); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

var quiet bool

const exitFail = 125

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(exitFail)
}

func why(err error) string {
	var pe *os.PathError
	var se *os.SyscallError
	var de *net.DNSError
	var ae *net.AddrError
	var ie *device.IPCError
	switch {
	case errors.As(err, &ie) && ie.Unwrap() != nil:
		return why(ie.Unwrap())
	case errors.As(err, &pe):
		return pe.Err.Error()
	case errors.As(err, &se):
		return se.Err.Error()
	case errors.As(err, &de):
		return de.Err
	case errors.As(err, &ae):
		return ae.Err
	}
	return err.Error()
}

func info(c, s string) {
	if !quiet {
		say(c, s)
	}
}

func warn(format string, a ...any) {
	say("33", "Warning: "+fmt.Sprintf(format, a...))
}

func say(c, s string) {
	pad := ""
	if ws, err := unix.IoctlGetWinsize(int(os.Stderr.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 0 {
		pad = strings.Repeat(" ", int(ws.Col)) + "\r"
	}
	fmt.Fprintf(os.Stderr, "%s\x1b[%sm%s\x1b[0m\n", pad, c, s)
}

func hx(field, b64 string) string {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		fatalf("Invalid %s: expected a 32-byte base64 key.", field)
	}
	return hex.EncodeToString(b)
}

func list(v string) []string {
	var out []string
	for s := range strings.SplitSeq(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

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

func wait(dev *device.Device, peers []string, d time.Duration) error {
	for _, h := range peers {
		var pk device.NoisePublicKey
		if err := pk.FromHex(h); err != nil {
			return err
		}
		if p := dev.LookupPeer(pk); p != nil {
			p.SendKeepalive()
		}
	}
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		s, err := dev.IpcGet()
		if err != nil {
			return err
		}
		if strings.Count(s, "last_handshake_time_sec=") == len(peers) && !strings.Contains(s, "last_handshake_time_sec=0\n") {
			return nil
		}
	}
	return fmt.Errorf("no response within %s", d)
}

func parse(path string) (addrs, dns []string, mtu int, uapi string, peers, routes []string) {
	f, err := os.Open(path)
	must("read "+path, err)
	defer f.Close()
	mtu = 1420
	var dev, out, pb strings.Builder
	sec, pk, nip := "", "", 0
	flush := func() {
		if sec != "peer" {
			return
		}
		n := len(peers) + 1
		if pk == "" {
			fatalf("No PublicKey for peer %d in %s.", n, path)
		}
		if nip == 0 {
			fatalf("No AllowedIPs for peer %d in %s.", n, path)
		}
		peers = append(peers, pk)
		fmt.Fprintf(&out, "public_key=%s\n%s", pk, pb.String())
		pk, nip = "", 0
		pb.Reset()
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.SplitN(sc.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			flush()
			sec = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch sec + "." + k {
		case "interface.privatekey":
			fmt.Fprintf(&dev, "private_key=%s\n", hx("PrivateKey", v))
		case "interface.address":
			for _, s := range list(v) {
				a, err := netip.ParseAddr(strings.SplitN(s, "/", 2)[0])
				if err != nil {
					fatalf("Invalid Address %q.", s)
				}
				addrs = append(addrs, netip.PrefixFrom(a, a.BitLen()).String())
			}
		case "interface.dns":
			for _, s := range list(v) {
				if a, err := netip.ParseAddr(s); err == nil {
					dns = append(dns, a.String())
				}
			}
		case "interface.mtu":
			if mtu, err = strconv.Atoi(v); err != nil {
				fatalf("Invalid MTU %q.", v)
			}
		case "peer.publickey":
			pk = hx("PublicKey", v)
		case "peer.presharedkey":
			fmt.Fprintf(&pb, "preshared_key=%s\n", hx("PresharedKey", v))
		case "peer.endpoint":
			ua, err := net.ResolveUDPAddr("udp", v)
			if err != nil {
				fatalf("Cannot resolve Endpoint %q: %s.", v, why(err))
			}
			ap := ua.AddrPort()
			fmt.Fprintf(&pb, "endpoint=%s\n", netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		case "peer.allowedips":
			for _, s := range list(v) {
				p, err := netip.ParsePrefix(s)
				if err != nil {
					fatalf("Invalid AllowedIPs %q.", s)
				}
				fmt.Fprintf(&pb, "allowed_ip=%s\n", p.Masked())
				nip++
				if r := p.Masked().String(); !slices.Contains(routes, r) {
					routes = append(routes, r)
				}
			}
		case "peer.persistentkeepalive":
			if v == "off" {
				break
			}
			n, err := strconv.ParseUint(v, 10, 16)
			if err != nil {
				fatalf("Invalid PersistentKeepalive %q.", v)
			}
			fmt.Fprintf(&pb, "persistent_keepalive_interval=%d\n", n)
		}
	}
	must("read "+path, sc.Err())
	flush()
	if len(addrs) == 0 {
		fatalf("No Address in the [Interface] section of %s.", path)
	}
	if len(peers) == 0 {
		fatalf("No [Peer] section in %s.", path)
	}
	if len(dns) == 0 {
		dns = []string{"1.1.1.1"}
	}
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
	return addrs, dns, mtu, dev.String() + out.String(), peers, routes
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

func bind(target, data string) error {
	if err := unix.Mount(tmpName, "/tmp", "tmpfs", 0, "mode=0755"); err != nil {
		return err
	}
	defer unix.Unmount("/tmp", unix.MNT_DETACH)
	f := filepath.Join("/tmp", filepath.Base(target))
	if err := os.WriteFile(f, []byte(data), 0o644); err != nil {
		return err
	}
	if err := os.Chmod(f, 0o644); err != nil {
		return err
	}
	return unix.Mount(f, target, "", unix.MS_BIND, "")
}

func tunfd() (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	ifr, _ := unix.NewIfreq(ifname)
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func vethfd(mtu int) (int, error) {
	p := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: ifname + "p"}}
	v := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: ifname, HardwareAddr: mac}, PeerName: p.Name, PeerMTU: uint32(mtu)}
	err := netlink.LinkAdd(v)
	if err == nil {
		err = netlink.LinkSetARPOff(v)
	}
	if err == nil {
		err = netlink.LinkSetUp(p)
	}
	if err != nil {
		return -1, err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1); err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: unix.ETH_P_ALL << 8, Ifindex: p.Index})
	}
	if err == nil {
		ev := [2]uint32{0x17, 0}
		ifr := struct {
			name [unix.IFNAMSIZ]byte
			data unsafe.Pointer
			_    [16]byte
		}{data: unsafe.Pointer(&ev)}
		copy(ifr.name[:], ifname)
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr))); e != 0 {
			err = e
		}
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func child(mtu int, addrs, dns []string, host string, routes []string, run string) {
	try("make mounts private", unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	try("replace /etc/resolv.conf", bind("/etc/resolv.conf", "nameserver "+strings.Join(dns, "\nnameserver ")+"\n"))
	if ns, err := os.ReadFile("/etc/nsswitch.conf"); err == nil {
		ls := strings.Split(string(ns), "\n")
		for i, l := range ls {
			if strings.HasPrefix(l, "hosts:") {
				ls[i] = "hosts: files dns"
			}
		}
		if s := strings.Join(ls, "\n"); s != string(ns) {
			try("replace /etc/nsswitch.conf", bind("/etc/nsswitch.conf", s))
		}
	}
	must("set the hostname", unix.Sethostname([]byte(host)))
	fd, err := tunfd()
	if err != nil {
		fd, err = vethfd(mtu)
	}
	must("create "+ifname, err)
	lo, err := netlink.LinkByName("lo")
	must("find the loopback interface", err)
	must("bring up the loopback interface", netlink.LinkSetUp(lo))
	l, err := netlink.LinkByName(ifname)
	must("find "+ifname, err)
	must("set the MTU of "+ifname, netlink.LinkSetMTU(l, mtu))
	must("bring up "+ifname, netlink.LinkSetUp(l))
	for _, a := range addrs {
		na, err := netlink.ParseAddr(a)
		must("parse address "+a, err)
		na.Flags = unix.IFA_F_NODAD
		must("add address "+a, netlink.AddrAdd(l, na))
	}
	for _, r := range routes {
		_, dst, err := net.ParseCIDR(r)
		must("parse route "+r, err)
		must("add a route to "+r, netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Scope: netlink.SCOPE_LINK, Dst: dst}))
	}
	gid := strconv.Itoa(os.Getgid())
	os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte(gid+" "+gid), 0)
	must("drop privileges", unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0))
	must("hand "+ifname+" to WireGuard", unix.Sendmsg(3, []byte{0}, unix.UnixRights(fd), nil, 0))
	unix.Close(fd)
	if n, _ := unix.Read(3, make([]byte, 1)); n != 1 {
		os.Exit(exitFail)
	}
	unix.Close(3)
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

func inTunnel() string {
	if t := os.Getenv(envName); t != "" {
		return t
	}
	m, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return ""
	}
	for l := range strings.SplitSeq(string(m), "\n") {
		if _, fs, ok := strings.Cut(l, " - "); ok && strings.HasPrefix(fs, "tmpfs "+tmpName+" ") {
			h, _ := os.Hostname()
			return h
		}
	}
	return ""
}

func main() {
	if _, err := unix.GetsockoptInt(3, unix.SOL_SOCKET, unix.SO_TYPE); err == nil && len(os.Args) == 8 && os.Args[1] == "__ns" {
		mtu, _ := strconv.Atoi(os.Args[2])
		child(mtu, strings.Split(os.Args[3], ","), strings.Split(os.Args[4], ","), os.Args[5], list(os.Args[6]), os.Args[7])
	}
	usage := fmt.Sprintf("Usage: %s [-s] <wg.conf|dir> [-c command]", os.Args[0])
	var args []string
	run := ""
	for i := 1; i < len(os.Args); i++ {
		switch a := os.Args[i]; {
		case a == "-s":
			quiet = true
		case a == "-c":
			rest := slices.Clone(os.Args[i+1:])
			if len(rest) > 1 {
				for j, r := range rest {
					rest[j] = "'" + strings.ReplaceAll(r, "'", `'\''`) + "'"
				}
			}
			if run = strings.Join(rest, " "); strings.TrimSpace(run) == "" {
				fatalf("-c needs a command.\n%s", usage)
			}
			i = len(os.Args)
		case len(a) > 1 && a[0] == '-':
			fatalf("Unknown option %s.\n%s", a, usage)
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
		fatalf("%s", usage)
	}
	path := args[0]
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		es, err := os.ReadDir(path)
		must("read "+path, err)
		var cs []string
		for _, e := range es {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				cs = append(cs, filepath.Join(path, e.Name()))
			}
		}
		if len(cs) == 0 {
			fatalf("No .conf files in %s.", path)
		}
		path = cs[rand.IntN(len(cs))]
		info("36", "Using "+path+".")
	}
	addrs, dns, mtu, uapi, peers, routes := parse(path)
	host := hostname(path)
	sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	must("create a socket pair", err)
	cf := os.NewFile(uintptr(sp[1]), "sock")
	cmd := exec.Command("/proc/self/exe", "__ns", strconv.Itoa(mtu), strings.Join(addrs, ","), strings.Join(dns, ","), host, strings.Join(routes, ","), run)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = os.Stdin, os.Stdout, os.Stderr, []*os.File{cf}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS | syscall.CLONE_NEWUTS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_NET_ADMIN, unix.CAP_NET_RAW},
		Pdeathsig:   syscall.SIGKILL,
	}
	runtime.LockOSThread()
	if err := cmd.Start(); err != nil {
		if errors.Is(err, syscall.EPERM) {
			fatalf("Cannot create the namespace: %s. Unprivileged user namespaces may be disabled on this system.", why(err))
		}
		fatalf("Cannot create the namespace: %s.", why(err))
	}
	cf.Close()
	var dev *device.Device
	fail := func(format string, a ...any) {
		if dev != nil {
			dev.Close()
		}
		cmd.Process.Kill()
		cmd.Wait()
		fatalf(format, a...)
	}
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(sp[0], make([]byte, 1), oob, 0)
	if err != nil {
		fail("Namespace setup failed: %s.", why(err))
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	var fds []int
	if err == nil && len(msgs) > 0 {
		fds, err = unix.ParseUnixRights(&msgs[0])
	}
	if err != nil || len(fds) == 0 {
		fail("Namespace setup failed: %s was not received.", ifname)
	}
	_, serr := unix.GetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_TYPE)
	unix.SetNonblock(fds[0], true)
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	dev = device.NewDevice(&tunFile{os.NewFile(uintptr(fds[0]), "tun"), mtu, make(chan tun.Event), serr == nil}, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(uapi); err != nil {
		fail("Cannot configure WireGuard: %s.", why(err))
	}
	if err := dev.Up(); err != nil {
		fail("Cannot start WireGuard: %s.", why(err))
	}
	info("34", "Handshaking...")
	if err := wait(dev, peers, 15*time.Second); err != nil {
		fail("Handshake failed: %s.", why(err))
	}
	info("32", "Success! Tunnel up.")
	signal.Ignore(os.Interrupt, syscall.SIGQUIT)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sigs {
			cmd.Process.Signal(s)
		}
	}()
	if _, err := unix.Write(sp[0], []byte{1}); err != nil {
		fail("Cannot start the shell: %s.", why(err))
	}
	cmd.Wait()
	dev.Close()
	info("35", "Tunnel "+host+" closed.")
	os.Exit(exitCode(cmd.ProcessState))
}

func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}
