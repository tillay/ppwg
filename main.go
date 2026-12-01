package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type conf struct {
	name, path string
	rel, lat   float64
	n, miss    int
	reqs       int
	since      time.Time
	until      time.Time
	busy       bool
	t          *tunnel
}

type tunnel struct {
	c      *conf
	p      *pool
	dev    *device.Device
	net    *netstack.Net
	v4, v6 bool
	tr     *http.Transport
}

type pool struct {
	mu    sync.Mutex
	confs []*conf
	size  int
	live  atomic.Pointer[[]*tunnel]
	wake  chan struct{}
	tick  <-chan time.Time
	ready chan struct{}
	once  sync.Once
}

type entry struct {
	addrs []netip.Addr
	exp   time.Time
}

var (
	hits  bool
	cache sync.Map
)

func fatalf(format string, a ...any) {
	out.exit(1, fmt.Sprintf(format, a...))
}

func must(what string, err error) {
	if err != nil {
		fatalf("Cannot %s: %s.", what, why(err))
	}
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

const (
	bold    = "1"
	dim     = "2"
	red     = "31"
	green   = "32"
	yellow  = "33"
	magenta = "35"
	cyan    = "36"
	white   = "97"
)

func warn(format string, a ...any) {
	say(yellow, "Warning: "+fmt.Sprintf(format, a...))
}

func say(color, s string) {
	if out.tty {
		s = paint(color, s)
	}
	out.log(s)
}

func paint(color, s string) string {
	return "\x1b[" + color + "m" + s + "\x1b[0m"
}

type term struct {
	mu    sync.Mutex
	tty   bool
	foot  []string
	shown []string
	width int
	dirty chan struct{}
}

var out = &term{dirty: make(chan struct{}, 1)}

func (t *term) init() {
	_, err := unix.IoctlGetTermios(int(os.Stderr.Fd()), unix.TCGETS)
	if t.tty = err == nil && os.Getenv("TERM") != "dumb"; !t.tty {
		return
	}
	os.Stderr.WriteString("\x1b[?25l")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, unix.SIGTERM)
	go func() {
		<-sig
		t.exit(130, "")
	}()
}

func (t *term) log(line string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.tty {
		os.Stderr.WriteString(line + "\n")
		return
	}
	t.render(line + "\x1b[K\n")
	select {
	case t.dirty <- struct{}{}:
	default:
	}
}

func (t *term) setFoot(foot []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.foot = foot
	t.render("")
}

func (t *term) home() string {
	if len(t.shown) > 1 {
		return fmt.Sprintf("\r\x1b[%dA", len(t.shown)-1)
	}
	return "\r"
}

func (t *term) render(head string) {
	w, h := 0, 0
	if ws, err := unix.IoctlGetWinsize(int(os.Stderr.Fd()), unix.TIOCGWINSZ); err == nil {
		w, h = int(ws.Col), int(ws.Row)
	}
	foot := t.foot[:min(len(t.foot), max(h-2, 0))]
	if head == "" && w == t.width && slices.Equal(foot, t.shown) {
		return
	}
	var b strings.Builder
	b.WriteString("\x1b[?2026h" + t.home() + head)
	for i, l := range foot {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(clip(l, w) + "\x1b[K")
	}
	b.WriteString("\x1b[J\x1b[?2026l")
	os.Stderr.WriteString(b.String())
	t.shown, t.width = foot, w
}

func (t *term) exit(code int, msg string) {
	t.mu.Lock()
	if t.tty {
		os.Stderr.WriteString(t.home() + "\x1b[J\x1b[?25h")
	}
	if msg != "" {
		os.Stderr.WriteString(msg + "\n")
	}
	os.Exit(code)
}

func clip(s string, w int) string {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			j := strings.IndexByte(s[i:], 'm')
			if j < 0 {
				return s[:i]
			}
			i += j + 1
			continue
		}
		if n == w-1 {
			return s[:i] + "\x1b[0m"
		}
		_, sz := utf8.DecodeRuneInString(s[i:])
		i, n = i+sz, n+1
	}
	return s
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

func parse(path string) (addrs, dns []netip.Addr, mtu int, uapi string, peers []string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	mtu = 1280
	var dev, out, pb strings.Builder
	sec, pk, nip, ka := "", "", 0, false
	bad := func(f, v string) { err = fmt.Errorf("invalid %s %q", f, v) }
	hx := func(f, v string) string {
		k, e := base64.StdEncoding.DecodeString(v)
		if e != nil || len(k) != 32 {
			err = fmt.Errorf("invalid %s: expected a 32-byte base64 key", f)
		}
		return hex.EncodeToString(k)
	}
	flush := func() {
		if sec != "peer" || err != nil {
			return
		}
		if pk == "" || nip == 0 {
			err = fmt.Errorf("peer %d needs a PublicKey and AllowedIPs", len(peers)+1)
			return
		}
		if !ka {
			pb.WriteString("persistent_keepalive_interval=25\n")
		}
		peers = append(peers, pk)
		fmt.Fprintf(&out, "public_key=%s\n%s", pk, pb.String())
		pk, nip, ka = "", 0, false
		pb.Reset()
	}
	for l := range strings.Lines(string(b)) {
		line := strings.TrimSpace(strings.SplitN(l, "#", 2)[0])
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
				a, e := netip.ParseAddr(strings.SplitN(s, "/", 2)[0])
				if e != nil {
					bad("Address", s)
				}
				addrs = append(addrs, a)
			}
		case "interface.dns":
			for _, s := range list(v) {
				if a, e := netip.ParseAddr(s); e == nil {
					dns = append(dns, a)
				}
			}
		case "interface.mtu":
			if mtu, err = strconv.Atoi(v); err != nil {
				bad("MTU", v)
			}
		case "peer.publickey":
			pk = hx("PublicKey", v)
		case "peer.presharedkey":
			fmt.Fprintf(&pb, "preshared_key=%s\n", hx("PresharedKey", v))
		case "peer.endpoint":
			ua, e := net.ResolveUDPAddr("udp", v)
			if e != nil {
				err = fmt.Errorf("cannot resolve Endpoint %q: %s", v, why(e))
				break
			}
			ap := ua.AddrPort()
			fmt.Fprintf(&pb, "endpoint=%s\n", netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		case "peer.allowedips":
			for _, s := range list(v) {
				p, e := netip.ParsePrefix(s)
				if e != nil {
					bad("AllowedIPs", s)
				}
				fmt.Fprintf(&pb, "allowed_ip=%s\n", p.Masked())
				nip++
			}
		case "peer.persistentkeepalive":
			if ka = true; v != "off" {
				n, e := strconv.ParseUint(v, 10, 16)
				if e != nil {
					bad("PersistentKeepalive", v)
				}
				fmt.Fprintf(&pb, "persistent_keepalive_interval=%d\n", n)
			}
		}
		if err != nil {
			return
		}
	}
	flush()
	switch {
	case err != nil:
	case len(addrs) == 0:
		err = errors.New("no Address in [Interface]")
	case len(peers) == 0:
		err = errors.New("no [Peer] section")
	}
	if len(dns) == 0 {
		dns = []netip.Addr{netip.AddrFrom4([4]byte{1, 1, 1, 1})}
	}
	return addrs, dns, mtu, dev.String() + out.String(), peers, err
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

func connect(p *pool, c *conf) (*tunnel, error) {
	addrs, dns, mtu, uapi, peers, err := parse(c.path)
	if err != nil {
		return nil, err
	}
	td, tn, err := netstack.CreateNetTUN(addrs, dns, mtu)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(td, conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	err = dev.IpcSet(uapi)
	if err == nil {
		err = dev.Up()
	}
	if err == nil {
		err = wait(dev, peers, 5*time.Second)
	}
	if err != nil {
		dev.Close()
		return nil, err
	}
	t := &tunnel{c: c, p: p, dev: dev, net: tn}
	for _, a := range addrs {
		t.v4, t.v6 = t.v4 || a.Is4(), t.v6 || a.Is6()
	}
	t.tr = &http.Transport{
		DialContext:         t.dial,
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig:     &tls.Config{ClientSessionCache: tls.NewLRUClientSessionCache(256)},
	}
	return t, nil
}

func (t *tunnel) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	if e, ok := cache.Load(host); ok && time.Now().Before(e.(entry).exp) {
		return e.(entry).addrs, nil
	}
	ss, err := t.net.LookupContextHost(ctx, host)
	if err != nil {
		return nil, err
	}
	var as []netip.Addr
	for _, s := range ss {
		if a, err := netip.ParseAddr(s); err == nil {
			as = append(as, a)
		}
	}
	slices.SortStableFunc(as, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() })
	cache.Store(host, entry{as, time.Now().Add(5 * time.Minute)})
	return as, nil
}

func (t *tunnel) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	as, err := t.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	err = fmt.Errorf("no usable address for %s", host)
	for _, a := range as {
		if a.Is4() && !t.v4 || a.Is6() && !t.v6 {
			continue
		}
		dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		c, e := t.net.DialContextTCPAddrPort(dctx, netip.AddrPortFrom(a, uint16(p)))
		cancel()
		if e == nil {
			return c, nil
		}
		err = e
	}
	cache.Delete(host)
	return nil, err
}

func (c *conf) event(ok bool, w float64) {
	b := 0.0
	if ok {
		b = 1
	}
	c.rel += w * (b - c.rel)
}

func (c *conf) score(avg float64) float64 {
	if c.lat == 0 || avg == 0 {
		return c.rel
	}
	return c.rel * min(2, max(0.25, avg/c.lat))
}

func (c *conf) cooldown() {
	c.until = time.Now().Add(time.Duration(float64(30*time.Second) / max(c.rel, 0.05)))
}

func (c *conf) free(now time.Time) bool {
	return c.t == nil && !c.busy && now.After(c.until)
}

func (c *conf) state(now time.Time) (string, string) {
	switch {
	case c.t != nil && c.miss > 0:
		return "paused", yellow
	case c.t != nil:
		return "up " + now.Sub(c.since).Truncate(time.Second).String(), green
	case c.busy:
		return "connecting", cyan
	case now.Before(c.until):
		return "cooldown " + c.until.Sub(now).Round(time.Second).String(), dim
	}
	return "idle", dim
}

func (p *pool) watch(t *tunnel) {
	var de *net.DNSError
	for range time.Tick(5 * time.Second) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		start := time.Now()
		_, err := t.net.LookupContextHost(ctx, "example.com")
		ok := err == nil || errors.As(err, &de) && !de.IsTimeout && ctx.Err() == nil
		cancel()
		if !p.probed(t, time.Since(start), ok) {
			return
		}
	}
}

func (p *pool) probed(t *tunnel, d time.Duration, ok bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := t.c
	if c.t != t {
		return false
	}
	c.n++
	if !ok {
		c.event(false, 0.25)
		if c.miss++; c.miss >= 2 {
			p.drop(c, "no response to 2 health probes")
			return false
		}
		p.publish()
		warn("Paused %s: health probe timed out.", c.name)
		return true
	}
	c.event(true, 0.1)
	ms := float64(d.Microseconds()) / 1000
	if c.lat == 0 {
		c.lat = ms
	}
	c.lat += 0.2 * (ms - c.lat)
	if c.miss > 0 {
		c.miss = 0
		p.publish()
		say(green, "Resumed "+c.name+".")
	}
	return true
}

func (p *pool) served(c *conf, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ok {
		c.event(true, 0.02)
		c.reqs++
	} else {
		c.event(false, 0.25)
	}
}

func (p *pool) avg() float64 {
	s, n := 0.0, 0
	for _, c := range p.confs {
		if c.t != nil && c.lat > 0 {
			s, n = s+c.lat, n+1
		}
	}
	return s / float64(max(n, 1))
}

func (p *pool) pick() *conf {
	avg, now, sum := p.avg(), time.Now(), 0.0
	var cs []*conf
	for _, c := range p.confs {
		if c.free(now) {
			cs, sum = append(cs, c), sum+c.score(avg)
		}
	}
	x := rand.Float64() * sum
	for i, c := range cs {
		if x -= c.score(avg); x < 0 || i == len(cs)-1 {
			return c
		}
	}
	return nil
}

func (p *pool) publish() {
	var ts []*tunnel
	for _, c := range p.confs {
		if c.t != nil && c.miss == 0 {
			ts = append(ts, c.t)
		}
	}
	p.live.Store(&ts)
}

func (p *pool) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *pool) drop(c *conf, reason string) {
	t := c.t
	c.t, c.miss = nil, 0
	c.cooldown()
	p.publish()
	warn("Dropped %s: %s.", c.name, reason)
	go func() {
		t.tr.CloseIdleConnections()
		t.dev.Close()
	}()
}

func (p *pool) start(c *conf) {
	<-p.tick
	say(cyan, "Connecting to "+c.name+"...")
	begin := time.Now()
	t, err := connect(p, c)
	p.mu.Lock()
	c.busy = false
	c.event(err == nil, 0.3)
	if err != nil {
		c.cooldown()
		warn("Cannot connect to %s: %s.", c.name, why(err))
	} else {
		c.t, c.n, c.reqs, c.since = t, 0, 0, time.Now()
		p.publish()
		go p.watch(t)
		say(green, fmt.Sprintf("Connected to %s in %s.", c.name, time.Since(begin).Round(time.Millisecond)))
	}
	p.mu.Unlock()
	p.poke()
}

func (p *pool) check() {
	p.mu.Lock()
	defer p.mu.Unlock()
	avg, now, best := p.avg(), time.Now(), 0.0
	var worst *conf
	for _, c := range p.confs {
		switch {
		case c.free(now):
			best = max(best, c.score(avg))
		case c.t != nil && c.rel < 0.25:
			p.drop(c, fmt.Sprintf("reliability %.2f is below 0.25", c.rel))
		case c.t != nil && c.n >= 10 && (worst == nil || c.score(avg) < worst.score(avg)):
			worst = c
		}
	}
	if worst != nil && worst.score(avg) < 0.5 && best > worst.score(avg) {
		p.drop(worst, fmt.Sprintf("score %.2f is below 0.50", worst.score(avg)))
	}
}

func (p *pool) fill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, c := range p.confs {
		if c.t != nil || c.busy {
			n++
		}
	}
	for ; n < p.size; n++ {
		c := p.pick()
		if c == nil {
			break
		}
		c.busy = true
		go p.start(c)
	}
	if !slices.ContainsFunc(p.confs, func(c *conf) bool { return c.busy }) {
		p.once.Do(func() { close(p.ready) })
	}
}

func (p *pool) run() {
	tk := time.NewTicker(2 * time.Second)
	for {
		p.check()
		p.fill()
		select {
		case <-tk.C:
		case <-p.wake:
		}
	}
}

func (p *pool) RoundTrip(r *http.Request) (*http.Response, error) {
	ts := *p.live.Load()
	if len(ts) == 0 {
		return nil, errors.New("no tunnels are up")
	}
	tries := 1
	if r.Body == nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		tries = min(3, len(ts))
	}
	start := time.Now()
	var t *tunnel
	var res *http.Response
	var err error
	for _, i := range rand.Perm(len(ts))[:tries] {
		t = ts[i]
		t0 := time.Now()
		if res, err = t.tr.RoundTrip(r); err == nil || r.Context().Err() != nil {
			break
		}
		p.served(t.c, false)
		if hits {
			say(red, fmt.Sprintf("%s %s %s via %s failed after %s: %s", start.Format("15:04:05"), r.Method, r.URL, t.c.name, time.Since(t0).Round(time.Millisecond), why(err)))
		}
	}
	if err == nil {
		res.Header.Set("X-Exit", t.c.name)
		p.served(t.c, true)
	}
	if hits {
		color, s := red, ""
		switch {
		case err != nil:
			s = why(err)
		case res.StatusCode < 400:
			color, s = white, res.Status
		default:
			color, s = yellow, res.Status
		}
		say(color, fmt.Sprintf("%s %s %s via %s: %s (%s)", start.Format("15:04:05"), r.Method, r.URL, t.c.name, s, time.Since(start).Round(time.Millisecond)))
	}
	return res, err
}

type cell struct{ text, color string }

func shade(v, bad, good float64) string {
	f := min(1, max(0, (v-bad)/(good-bad)))
	r, g := 230.0, 200.0
	if f < 0.5 {
		g = 60 + 280*f
	} else {
		r = 230 - 300*(f-0.5)
	}
	return fmt.Sprintf("38;2;%d;%d;60", int(r), int(g))
}

func rank(c *conf) int {
	switch {
	case c.t != nil:
		return 0
	case c.busy:
		return 1
	}
	return 2
}

func (p *pool) table(active bool) [][]cell {
	avg, now := p.avg(), time.Now()
	cs := slices.Clone(p.confs)
	if active {
		cs = slices.DeleteFunc(cs, func(c *conf) bool { return rank(c) == 2 })
	}
	slices.SortStableFunc(cs, func(a, b *conf) int {
		if r := cmp.Compare(rank(a), rank(b)); r != 0 {
			return r
		}
		if a.t != nil {
			return a.since.Compare(b.since)
		}
		return cmp.Compare(b.score(avg), a.score(avg))
	})
	rows := [][]cell{{{"NAME", dim}, {"STATE", dim}, {"SCORE", dim}, {"RELIABILITY", dim}, {"LATENCY", dim}, {"PROBES", dim}, {"REQUESTS", dim}}}
	for _, c := range cs {
		st, color := c.state(now)
		lat := cell{"-", dim}
		if c.lat > 0 {
			lat = cell{fmt.Sprintf("%.0fms", c.lat), shade(c.lat, 400, 50)}
		}
		rows = append(rows, []cell{
			{c.name, color},
			{st, color},
			{fmt.Sprintf("%.2f", c.score(avg)), shade(c.score(avg), 0.25, 1.5)},
			{fmt.Sprintf("%.2f", c.rel), shade(c.rel, 0.25, 1)},
			lat,
			{strconv.Itoa(c.n), ""},
			{strconv.Itoa(c.reqs), ""},
		})
	}
	return rows
}

func layout(rows [][]cell, color bool) []string {
	var w []int
	for _, r := range rows {
		for i, c := range r {
			if i == len(w) {
				w = append(w, 0)
			}
			w[i] = max(w[i], utf8.RuneCountInString(c.text))
		}
	}
	lines := make([]string, len(rows))
	for i, r := range rows {
		var b strings.Builder
		for j, c := range r {
			if color && c.color != "" {
				b.WriteString(paint(c.color, c.text))
			} else {
				b.WriteString(c.text)
			}
			if j < len(r)-1 {
				b.WriteString(strings.Repeat(" ", w[j]-utf8.RuneCountInString(c.text)+2))
			}
		}
		lines[i] = b.String()
	}
	return lines
}

func (p *pool) status(w http.ResponseWriter) {
	p.mu.Lock()
	rows := p.table(false)
	p.mu.Unlock()
	fmt.Fprintln(w, strings.Join(layout(rows, false), "\n"))
}

func (p *pool) summary() []string {
	p.mu.Lock()
	rows := p.table(true)
	up, avg := len(*p.live.Load()), p.avg()
	p.mu.Unlock()
	lat := "-"
	if avg > 0 {
		lat = fmt.Sprintf("%.0fms", avg)
	}
	foot := []string{paint(bold, fmt.Sprintf("── %d/%d tunnels up · avg latency %s ──", up, p.size, lat))}
	for _, l := range layout(rows, true) {
		foot = append(foot, "  "+l)
	}
	return foot
}

func (p *pool) ui() {
	tk := time.NewTicker(time.Second)
	for {
		out.setFoot(p.summary())
		select {
		case <-tk.C:
		case <-out.dirty:
		}
	}
}

func handler(p *pool) http.Handler {
	rp := &httputil.ReverseProxy{
		Transport:     p,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Host = ""
			pr.Out.Header.Del("Dest")
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, why(err), http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := r.Header.Get("Dest")
		if d == "" {
			p.status(w)
			return
		}
		u, err := url.Parse(d)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			http.Error(w, "Dest must be a full http:// or https:// URL", http.StatusBadRequest)
			return
		}
		r.URL = u
		rp.ServeHTTP(w, r)
	})
}

func main() {
	n := flag.Int("n", 0, "maximum number of concurrent VPN sessions (0 for all)")
	port := flag.Int("p", 1090, "port to listen on")
	flag.BoolVar(&hits, "l", false, "log every request")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-n max] [-p port] [-l] <dir>\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(1)
	}
	out.init()
	dir := flag.Arg(0)
	es, err := os.ReadDir(dir)
	must("read "+dir, err)
	p := &pool{wake: make(chan struct{}, 1), tick: time.Tick(100 * time.Millisecond), ready: make(chan struct{})}
	for _, e := range es {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
			p.confs = append(p.confs, &conf{name: strings.TrimSuffix(e.Name(), ".conf"), path: filepath.Join(dir, e.Name()), rel: 1})
		}
	}
	if len(p.confs) == 0 {
		fatalf("No .conf files in %s.", dir)
	}
	if p.size = len(p.confs); *n > 0 {
		p.size = min(*n, p.size)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))
	ln, err := net.Listen("tcp", addr)
	must("listen on "+addr, err)
	p.live.Store(&[]*tunnel{})
	go p.run()
	if out.tty {
		go p.ui()
	}
	<-p.ready
	up := len(*p.live.Load())
	if up == 0 {
		fatalf("No tunnels came up.")
	}
	say(magenta, fmt.Sprintf("Listening on http://%s with %d/%d tunnels up.", addr, up, p.size))
	must("serve", http.Serve(ln, handler(p)))
}
