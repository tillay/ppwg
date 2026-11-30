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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type tunFile struct {
	f   *os.File
	mtu int
	ev  chan tun.Event
}

func (t *tunFile) File() *os.File           { return t.f }
func (t *tunFile) MTU() (int, error)        { return t.mtu, nil }
func (t *tunFile) Name() (string, error)    { return "wg0", nil }
func (t *tunFile) Events() <-chan tun.Event { return t.ev }
func (t *tunFile) BatchSize() int           { return 1 }
func (t *tunFile) Close() error             { close(t.ev); return t.f.Close() }

func (t *tunFile) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	n, err := t.f.Read(bufs[0][off:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (t *tunFile) Write(bufs [][]byte, off int) (int, error) {
	for i, b := range bufs {
		if _, err := t.f.Write(b[off:]); err != nil {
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
	if quiet {
		return
	}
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
	for _, s := range strings.Split(v, ",") {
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
		return "wgcli"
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

func parse(path string) (addrs, dns []string, mtu int, uapi string, peers []string) {
	f, err := os.Open(path)
	if err != nil {
		fatalf("Cannot read %s: %s.", path, why(err))
	}
	defer f.Close()
	mtu = 1420
	var b strings.Builder
	sec := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.SplitN(sc.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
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
			fmt.Fprintf(&b, "private_key=%s\n", hx("PrivateKey", v))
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
			h := hx("PublicKey", v)
			peers = append(peers, h)
			fmt.Fprintf(&b, "public_key=%s\n", h)
		case "peer.presharedkey":
			fmt.Fprintf(&b, "preshared_key=%s\n", hx("PresharedKey", v))
		case "peer.endpoint":
			ua, err := net.ResolveUDPAddr("udp", v)
			if err != nil {
				fatalf("Cannot resolve Endpoint %q: %s.", v, why(err))
			}
			ap := ua.AddrPort()
			fmt.Fprintf(&b, "endpoint=%s\n", netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		case "peer.allowedips":
			for _, s := range list(v) {
				fmt.Fprintf(&b, "allowed_ip=%s\n", s)
			}
		case "peer.persistentkeepalive":
			fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", v)
		}
	}
	if err := sc.Err(); err != nil {
		fatalf("Cannot read %s: %s.", path, why(err))
	}
	if len(addrs) == 0 {
		fatalf("No Address in the [Interface] section of %s.", path)
	}
	if len(peers) == 0 {
		fatalf("No [Peer] section in %s.", path)
	}
	if len(dns) == 0 {
		dns = []string{"1.1.1.1"}
	}
	return addrs, dns, mtu, b.String(), peers
}

func must(what string, err error) {
	if err != nil {
		fatalf("Cannot %s: %s.", what, why(err))
	}
}

func bind(target, data string) error {
	f, err := os.CreateTemp("", "wgcli")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return err
	}
	if _, err := f.WriteString(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return unix.Mount(f.Name(), target, "", unix.MS_BIND, "")
}

func child(mtu int, addrs, dns []string, host, run string) {
	must("make mounts private", unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""))
	must("replace /etc/resolv.conf", bind("/etc/resolv.conf", "nameserver "+strings.Join(dns, "\nnameserver ")+"\n"))
	if ns, err := os.ReadFile("/etc/nsswitch.conf"); err == nil {
		ls := strings.Split(string(ns), "\n")
		for i, l := range ls {
			if strings.HasPrefix(l, "hosts:") {
				ls[i] = "hosts: files dns"
			}
		}
		must("replace /etc/nsswitch.conf", bind("/etc/nsswitch.conf", strings.Join(ls, "\n")))
	}
	must("set the hostname", unix.Sethostname([]byte(host)))
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	must("open /dev/net/tun", err)
	ifr, err := unix.NewIfreq("wg0")
	must("create wg0", err)
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	must("create wg0", unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr))
	lo, err := netlink.LinkByName("lo")
	must("find the loopback interface", err)
	must("bring up the loopback interface", netlink.LinkSetUp(lo))
	l, err := netlink.LinkByName("wg0")
	must("find wg0", err)
	must("set the MTU of wg0", netlink.LinkSetMTU(l, mtu))
	must("bring up wg0", netlink.LinkSetUp(l))
	routed := map[int]bool{}
	for _, a := range addrs {
		na, err := netlink.ParseAddr(a)
		must("parse address "+a, err)
		na.Flags = unix.IFA_F_NODAD
		must("add address "+a, netlink.AddrAdd(l, na))
		if _, bits := na.Mask.Size(); !routed[bits] {
			routed[bits] = true
			must("add the default route", netlink.RouteAdd(&netlink.Route{
				LinkIndex: l.Attrs().Index,
				Scope:     netlink.SCOPE_LINK,
				Dst:       &net.IPNet{IP: make(net.IP, bits/8), Mask: net.CIDRMask(0, bits)},
			}))
		}
	}
	gid := strconv.Itoa(os.Getgid())
	os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte(gid+" "+gid), 0)
	must("drop privileges", unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0))
	must("hand wg0 to WireGuard", unix.Sendmsg(3, []byte{0}, unix.UnixRights(fd), nil, 0))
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
	must("run "+sh, syscall.Exec(sh, argv, os.Environ()))
}

func main() {
	if len(os.Args) == 7 && os.Args[1] == "__ns" {
		mtu, _ := strconv.Atoi(os.Args[2])
		child(mtu, strings.Split(os.Args[3], ","), strings.Split(os.Args[4], ","), os.Args[5], os.Args[6])
	}
	var args []string
	run := ""
	for i := 1; i < len(os.Args); i++ {
		switch a := os.Args[i]; {
		case a == "-s":
			quiet = true
		case a == "-c" && i+1 < len(os.Args):
			i++
			run = os.Args[i]
		default:
			args = append(args, a)
		}
	}
	if len(args) != 1 {
		fatalf("Usage: %s [-s] <wg.conf|dir> [-c command]", os.Args[0])
	}
	path := args[0]
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		es, err := os.ReadDir(path)
		if err != nil {
			fatalf("Cannot read %s: %s.", path, why(err))
		}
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
	addrs, dns, mtu, uapi, peers := parse(path)
	sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		fatalf("Cannot create a socket pair: %s.", why(err))
	}
	cf := os.NewFile(uintptr(sp[1]), "sock")
	cmd := exec.Command("/proc/self/exe", "__ns", strconv.Itoa(mtu), strings.Join(addrs, ","), strings.Join(dns, ","), hostname(path), run)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = os.Stdin, os.Stdout, os.Stderr, []*os.File{cf}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWNS | syscall.CLONE_NEWUTS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
		AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_NET_ADMIN},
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
	if err != nil || len(msgs) == 0 {
		fail("Namespace setup failed.")
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) == 0 {
		fail("Namespace setup failed: wg0 was not received.")
	}
	unix.SetNonblock(fds[0], true)
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	dev = device.NewDevice(&tunFile{os.NewFile(uintptr(fds[0]), "tun"), mtu, make(chan tun.Event)}, conn.NewDefaultBind(), logger)
	if err := dev.IpcSet(uapi); err != nil {
		fail("Cannot configure WireGuard: %s.", why(err))
	}
	if err := dev.Up(); err != nil {
		fail("Cannot start WireGuard: %s.", why(err))
	}
	info("33", "Handshaking...")
	if err := wait(dev, peers, 15*time.Second); err != nil {
		fail("Handshake failed: %s.", why(err))
	}
	info("32", "Tunnel up.")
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
	info("94", "Tunnel closed.")
	os.Exit(exitCode(cmd.ProcessState))
}

func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}
