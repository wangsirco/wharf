package agent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Whole-home blocking, from the section 'owp_global' of /etc/config/owpdev:
//
//	config global 'owp_global'
//		option enabled '1'
//		list domain 'example.com'     # suffixes (expanded from services by the panel)
//		list cidr '198.51.100.0/24'
//		list exempt 'aa:bb:..'        # devices the list does not apply to
//		list force_dns 'aa:bb:..'     # devices whose DNS is sent to the router
//
// Domains are refused by the home's dnsmasq itself (a conf-dir file answering
// 0.0.0.0 / ::), so names sharing a CDN with them keep working. Exempt devices
// get a second dnsmasq of our own (bypassPort) that does not read that file; the
// redirect to it exists only while it answers, so a dead entrance means "blocked
// like everyone else", never "no DNS". IP ranges go through the firewall.

const (
	globalSection = "owp_global"
	globalSet     = "owp_gb"
	blockConfDir  = "/tmp/dnsmasq.d"
	blockConfPath = blockConfDir + "/owp-block.conf"
	bypassConf    = "/var/etc/owp-bypass.conf"
	bypassPID     = "/var/run/owp-bypass.pid"
	bypassPort    = 5354
	probeName     = "owp-probe.invalid"

	maxOffenders = 256
)

type GlobalBlock struct {
	Enabled  bool
	Domains  []string
	CIDRs    []string
	Exempt   []string // lower-case MACs
	ForceDNS []string // lower-case MACs
}

// Active: the list does something.
func (g GlobalBlock) Active() bool { return g.Enabled && len(g.Domains)+len(g.CIDRs) > 0 }

func validDomain(d string) bool {
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") {
		return false
	}
	for _, c := range d {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func macList(s Section, k string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range secList(s, k) {
		hw, err := net.ParseMAC(v)
		if err != nil || seen[hw.String()] {
			continue
		}
		seen[hw.String()] = true
		out = append(out, hw.String())
	}
	sort.Strings(out)
	return out
}

func globalFromSection(s Section) GlobalBlock {
	g := GlobalBlock{Enabled: secStr(s, "enabled") == "1", Exempt: macList(s, "exempt"), ForceDNS: macList(s, "force_dns")}
	seen := map[string]bool{}
	for _, d := range secList(s, "domain") {
		d = strings.ToLower(strings.TrimSpace(d))
		if validDomain(d) && !seen[d] {
			seen[d] = true
			g.Domains = append(g.Domains, d)
		}
	}
	sort.Strings(g.Domains)
	for _, c := range secList(s, "cidr") {
		if pr, err := netip.ParsePrefix(c); err == nil && pr.Addr().Is4() {
			g.CIDRs = append(g.CIDRs, pr.Masked().String())
		} else if a, err := netip.ParseAddr(c); err == nil && a.Is4() {
			g.CIDRs = append(g.CIDRs, a.String())
		}
	}
	return g
}

func loadGlobal() GlobalBlock {
	all, err := uciGetConfig("owpdev")
	if err != nil || all[globalSection] == nil || all[globalSection][".type"] != "global" {
		return GlobalBlock{}
	}
	return globalFromSection(all[globalSection])
}

// bypassCanaries: names whose absence tells browsers and phones to use the network's DNS.
var bypassCanaries = []string{"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"}

// blockConf is the dnsmasq file for g ("" = no file).
func blockConf(g GlobalBlock) string {
	if !g.Enabled || len(g.Domains) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Wharf: whole-home blocking (written by owp-agent, do not edit)\n")
	fmt.Fprintf(&b, "address=/%s/127.0.0.1\n", probeName)
	// Firefox's automatic DNS over HTTPS and Apple's iCloud Private Relay skip the
	// router's DNS, and with it the list; both stay off on networks that say these
	// names do not exist. Exempt devices ask the other dnsmasq and keep them.
	for _, d := range bypassCanaries {
		fmt.Fprintf(&b, "local=/%s/\n", d)
	}
	for _, d := range g.Domains {
		fmt.Fprintf(&b, "address=/%s/#\n", d)
	}
	return b.String()
}

// bypassConfFor is the configuration of the exempt devices' dnsmasq: the same
// upstreams and records as the home's dnsmasq (section dns), local names asked
// from the home's dnsmasq, and none of the blocking file.
func bypassConfFor(dns Section, router, logFile string, haveUser bool) string {
	mainPort := secStr(dns, "port")
	if mainPort == "" || mainPort == "0" {
		mainPort = "53"
	}
	main := "127.0.0.1#" + mainPort
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("# Wharf: DNS for devices exempt from whole-home blocking (written by owp-agent)")
	w("port=%d", bypassPort)
	w("listen-address=%s", router)
	w("bind-interfaces")
	w("no-hosts")
	w("cache-size=1000")
	w("pid-file=%s", bypassPID)
	if haveUser {
		w("user=dnsmasq")
		w("group=dnsmasq")
	}
	if logFile != "" {
		w("log-queries=extra")
		w("log-facility=%s", logFile)
	}
	w("address=/%s/127.0.0.1", probeName)
	if secStr(dns, "noresolv") == "1" {
		w("no-resolv")
	} else {
		rf := secStr(dns, "resolvfile")
		if rf == "" {
			rf = "/tmp/resolv.conf.d/resolv.conf.auto"
		}
		w("resolv-file=%s", rf)
	}
	for _, s := range secList(dns, "server") {
		w("server=%s", s)
	}
	for _, a := range secList(dns, "address") {
		w("address=%s", a)
	}
	// the home's own names (DHCP hostnames, wharf.lan, custom records) and reverse lookups
	locals := map[string]bool{}
	if l := strings.Trim(secStr(dns, "local"), "/"); l != "" {
		locals[l] = true
	}
	if d := secStr(dns, "domain"); d != "" {
		locals[d] = true
	}
	ls := make([]string, 0, len(locals))
	for l := range locals {
		ls = append(ls, l)
	}
	sort.Strings(ls)
	for _, l := range ls {
		w("server=/%s/%s", l, main)
	}
	w("server=/in-addr.arpa/%s", main)
	w("addn-hosts=/tmp/hosts")
	return b.String()
}

// globalRules are the firewall rules of g. perDevForce: devices whose own policy
// already redirects their DNS (their rules come first and win).
func globalRules(g GlobalBlock, router string, bypassUp bool, perDevForce map[string]bool) (fwd, nat []string) {
	if !g.Active() {
		return nil, nil
	}
	exempt := map[string]bool{}
	for _, m := range g.Exempt {
		exempt[m] = true
	}
	mm := func(m string) string { return "-m mac --mac-source " + m }
	if len(g.CIDRs) > 0 {
		for _, m := range g.Exempt {
			fwd = append(fwd, mm(m)+" -m set --match-set "+globalSet+" dst -j RETURN")
		}
		fwd = append(fwd, "-m set --match-set "+globalSet+" dst -p tcp -j REJECT --reject-with tcp-reset",
			"-m set --match-set "+globalSet+" dst -j REJECT")
	}
	dnat := func(m, match, to string) {
		for _, proto := range []string{"udp", "tcp"} {
			nat = append(nat, mm(m)+match+" -p "+proto+" --dport 53 -j DNAT --to-destination "+to)
		}
	}
	force := map[string]bool{}
	for _, m := range g.ForceDNS {
		force[m] = true
		if perDevForce[m] {
			continue
		}
		to := router + ":53"
		if exempt[m] && bypassUp {
			to = router + ":" + strconv.Itoa(bypassPort)
		}
		dnat(m, "", to)
		for _, proto := range []string{"udp", "tcp"} {
			fwd = append(fwd, mm(m)+" -p "+proto+" --dport 853 -j REJECT")
		}
	}
	if bypassUp {
		for _, m := range g.Exempt {
			if !force[m] && !perDevForce[m] {
				dnat(m, " -d "+router, router+":"+strconv.Itoa(bypassPort))
			}
		}
	}
	return fwd, nat
}

// Offender is a device asking a DNS server other than the router.
type Offender struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	DNS  string `json:"dns"`
	Port int    `json:"port"`
	Seen int64  `json:"seen"`
}

// parseBypass reads /proc/net/nf_conntrack: LAN devices with DNS (53) or DoT (853)
// connections to somewhere other than the router. Connections already redirected
// to the router (reply source = router) do not count.
func parseBypass(r io.Reader, lan netip.Prefix, router netip.Addr) map[string]Offender {
	out := map[string]Offender{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "dport=53 ") && !strings.Contains(line, "dport=853 ") {
			continue
		}
		var srcs, dsts, dports []string
		for _, f := range strings.Fields(line) {
			switch {
			case strings.HasPrefix(f, "src="):
				srcs = append(srcs, f[4:])
			case strings.HasPrefix(f, "dst="):
				dsts = append(dsts, f[4:])
			case strings.HasPrefix(f, "dport="):
				dports = append(dports, f[6:])
			}
		}
		if len(srcs) < 2 || len(dsts) < 1 || len(dports) < 1 || (dports[0] != "53" && dports[0] != "853") {
			continue
		}
		src, err1 := netip.ParseAddr(srcs[0])
		dst, err2 := netip.ParseAddr(dsts[0])
		reply, err3 := netip.ParseAddr(srcs[1])
		if err1 != nil || err2 != nil || err3 != nil || !lan.Contains(src) || src == router || dst == router || lan.Contains(dst) || reply == router {
			continue
		}
		port, _ := strconv.Atoi(dports[0])
		if len(out) < maxOffenders {
			out[src.String()] = Offender{IP: src.String(), DNS: dst.String(), Port: port}
		}
	}
	return out
}

// dnsProbe sends one query for probeName and reports whether any answer came back.
func dnsProbe(addr string, timeout time.Duration) bool {
	c, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return false
	}
	defer c.Close()
	q := []byte{0x77, 0x68, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(probeName, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(q); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	return err == nil && n >= 12 && buf[0] == 0x77 && buf[1] == 0x68
}

// ---- runtime -------------------------------------------------------------

type GlobalStatus struct {
	Enabled      bool       `json:"enabled"`
	Active       bool       `json:"active"`
	Domains      int        `json:"domains"`
	CIDRs        int        `json:"cidrs"`
	BypassWanted bool       `json:"bypass_wanted"`
	BypassUp     bool       `json:"bypass_up"`
	Error        string     `json:"error,omitempty"`
	Offenders    []Offender `json:"offenders"`
}

type globalRT struct {
	reloadMu sync.Mutex // one dnsmasq restart at a time

	mu        sync.Mutex
	cfg       GlobalBlock
	err       string
	cmd       *exec.Cmd
	running   bool
	up        bool
	wantConf  string
	runConf   string
	nextStart time.Time
	backoff   time.Duration
	offenders map[string]Offender

	// onDown rebuilds the firewall at once when the entrance dies, so exempt
	// devices are not pointed at a dead port until the next tick
	onDown func()
}

func newGlobalRT() *globalRT {
	killStaleBypass()
	return &globalRT{offenders: map[string]Offender{}}
}

// killStaleBypass stops an entrance left behind by a previous agent.
func killStaleBypass() {
	b, err := os.ReadFile(bypassPID)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return
	}
	if cl, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil && strings.Contains(string(cl), bypassConf) {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	_ = os.Remove(bypassPID)
}

// setBlockConf writes the dnsmasq file when it changed and restarts dnsmasq;
// when dnsmasq does not come back it restores the previous file.
func setBlockConf(want string) error {
	old, _ := os.ReadFile(blockConfPath)
	if string(old) == want {
		return nil
	}
	write := func(c string) error {
		if c == "" {
			if err := os.Remove(blockConfPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		if err := os.MkdirAll(blockConfDir, 0o755); err != nil {
			return err
		}
		tmp := blockConfPath + ".tmp"
		if err := os.WriteFile(tmp, []byte(c), 0o644); err != nil {
			return err
		}
		return os.Rename(tmp, blockConfPath)
	}
	restart := func(c string) bool {
		if _, err := run(30*time.Second, "/etc/init.d/dnsmasq", "restart"); err != nil {
			log.Printf("global: dnsmasq restart: %v", err)
		}
		if c == "" {
			return true // nothing of ours to check: the home's dnsmasq is back as it was
		}
		for i := 0; i < 10; i++ {
			time.Sleep(500 * time.Millisecond)
			if dnsProbe("127.0.0.1:53", time.Second) {
				return true
			}
		}
		return false
	}
	if err := write(want); err != nil {
		return fmt.Errorf("写入 DNS 拦截名单失败：%v", err)
	}
	if restart(want) {
		log.Printf("global: dnsmasq restarted with %d bytes of blocking", len(want))
		return nil
	}
	_ = write(string(old))
	restart(string(old))
	return errors.New("DNS 没能按新名单启动，已恢复原来的名单")
}

func haveDnsmasqUser() bool {
	b, err := os.ReadFile("/etc/passwd")
	return err == nil && (strings.Contains(string(b), "\ndnsmasq:") || strings.HasPrefix(string(b), "dnsmasq:"))
}

func homeDnsmasq() Section {
	all, err := uciGetConfig("dhcp")
	if err != nil {
		return Section{}
	}
	ids := make([]string, 0)
	for id, s := range all {
		if s[".type"] == "dnsmasq" {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return Section{}
	}
	return all[ids[0]]
}

// reload applies a new configuration (called from Policy.Reload).
func (rt *globalRT) reload(g GlobalBlock, router string, dnsLog string) error {
	rt.reloadMu.Lock()
	defer rt.reloadMu.Unlock()

	// IP ranges
	if len(g.CIDRs) > 0 && g.Enabled {
		var b strings.Builder
		fmt.Fprintf(&b, "create %s hash:net family inet maxelem 65536 -exist\nflush %s\n", globalSet, globalSet)
		for _, c := range g.CIDRs {
			fmt.Fprintf(&b, "add %s %s -exist\n", globalSet, c)
		}
		if _, err := runIn(30*time.Second, b.String(), "ipset", "restore", "-!"); err != nil {
			log.Printf("global: set: %v", err)
		}
	}

	err := setBlockConf(blockConf(g))
	want := ""
	if g.Active() && len(g.Exempt) > 0 {
		want = bypassConfFor(homeDnsmasq(), router, dnsLog, haveDnsmasqUser())
	}
	rt.mu.Lock()
	rt.cfg, rt.wantConf = g, want
	rt.err = ""
	if err != nil {
		rt.err = err.Error()
	}
	rt.backoff, rt.nextStart = 0, time.Time{}
	rt.mu.Unlock()
	rt.tick()
	return err
}

// destroySet runs after the rules stopped referring to the set.
func (rt *globalRT) destroySetIfUnused() {
	rt.mu.Lock()
	need := rt.cfg.Enabled && len(rt.cfg.CIDRs) > 0
	rt.mu.Unlock()
	if !need {
		_, _ = run(5*time.Second, "ipset", "destroy", globalSet)
	}
}

// tick keeps the exempt entrance running when it is wanted (and only then), and
// reports whether it answers. Called every 20 s and after each reload.
func (rt *globalRT) tick() {
	rt.mu.Lock()
	want, running, runConf := rt.wantConf, rt.running, rt.runConf
	rt.mu.Unlock()

	if running && (want == "" || want != runConf) {
		rt.stop()
		running = false
	}
	if want == "" {
		rt.mu.Lock()
		rt.up = false
		rt.mu.Unlock()
		return
	}
	if !running {
		rt.mu.Lock()
		wait := time.Now().Before(rt.nextStart)
		rt.mu.Unlock()
		if wait {
			return
		}
		if err := rt.start(want); err != nil {
			log.Printf("global: start exempt DNS: %v", err)
			rt.failed()
			return
		}
		time.Sleep(time.Second)
	}
	addr := ""
	if i := strings.Index(want, "listen-address="); i >= 0 {
		addr, _, _ = strings.Cut(want[i+len("listen-address="):], "\n")
	}
	ok := addr != "" && dnsProbe(net.JoinHostPort(addr, strconv.Itoa(bypassPort)), 2*time.Second)
	rt.mu.Lock()
	rt.up = ok
	if ok {
		rt.backoff = 0
	}
	rt.mu.Unlock()
	if !ok {
		log.Printf("global: exempt DNS entrance does not answer; exempt devices fall back to the home DNS")
		rt.stop()
		rt.failed()
	}
}

func (rt *globalRT) failed() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.backoff == 0 {
		rt.backoff = 10 * time.Second
	} else if rt.backoff < 5*time.Minute {
		rt.backoff *= 2
	}
	rt.nextStart = time.Now().Add(rt.backoff)
	rt.up = false
}

func (rt *globalRT) start(conf string) error {
	if err := os.MkdirAll("/var/etc", 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(bypassConf, []byte(conf), 0o644); err != nil {
		return err
	}
	cmd := exec.Command("dnsmasq", "-k", "-C", bypassConf)
	if err := cmd.Start(); err != nil {
		return err
	}
	rt.mu.Lock()
	rt.cmd, rt.running, rt.runConf = cmd, true, conf
	rt.mu.Unlock()
	go func() {
		err := cmd.Wait()
		rt.mu.Lock()
		unexpected := rt.cmd == cmd
		if unexpected {
			rt.running, rt.up, rt.cmd = false, false, nil
		}
		down := rt.onDown
		rt.mu.Unlock()
		log.Printf("global: exempt DNS entrance exited: %v", err)
		if unexpected && down != nil {
			down()
		}
	}()
	return nil
}

func (rt *globalRT) stop() {
	rt.mu.Lock()
	cmd := rt.cmd
	rt.cmd, rt.running, rt.up, rt.runConf = nil, false, false, ""
	rt.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _, _ = cmd.Process.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
		}
	}
	if cmd != nil {
		_ = os.Remove(bypassConf)
		_ = os.Remove(bypassPID)
	}
}

// scan refreshes who asks other DNS servers (kept for an hour, at most maxOffenders).
func (rt *globalRT) scan(lan netip.Prefix, router netip.Addr) {
	f, err := os.Open("/proc/net/nf_conntrack")
	if err != nil {
		return
	}
	found := parseBypass(io.LimitReader(f, 32<<20), lan, router)
	f.Close()
	macs := arpTable()
	now := time.Now().Unix()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for ip, o := range found {
		o.MAC, o.Seen = macs[ip], now
		if _, ok := rt.offenders[ip]; ok || len(rt.offenders) < maxOffenders {
			rt.offenders[ip] = o
		}
	}
	for ip, o := range rt.offenders {
		if now-o.Seen > 3600 {
			delete(rt.offenders, ip)
		}
	}
}

func arpTable() map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) >= 4 && f[3] != "00:00:00:00:00:00" {
			out[f[0]] = strings.ToLower(f[3])
		}
	}
	return out
}

func (rt *globalRT) state() (GlobalBlock, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.cfg, rt.up
}

func (rt *globalRT) status() GlobalStatus {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	st := GlobalStatus{Enabled: rt.cfg.Enabled, Active: rt.cfg.Active(), Domains: len(rt.cfg.Domains), CIDRs: len(rt.cfg.CIDRs),
		BypassWanted: rt.wantConf != "", BypassUp: rt.up, Error: rt.err, Offenders: []Offender{}}
	for _, o := range rt.offenders {
		st.Offenders = append(st.Offenders, o)
	}
	sort.Slice(st.Offenders, func(i, j int) bool { return st.Offenders[i].IP < st.Offenders[j].IP })
	return st
}
