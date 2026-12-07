package agent

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestGlobalFromSection(t *testing.T) {
	g := globalFromSection(Section{".type": "global", "enabled": "1",
		"domain":    []any{"Example.com", "example.com", "bad_domain", "cdn.example.net"},
		"cidr":      []any{"198.51.100.7/24", "203.0.113.9", "2001:db8::/32"},
		"exempt":    []any{"AA:BB:CC:00:00:01", "aa:bb:cc:00:00:01", "nope"},
		"force_dns": "aa:bb:cc:00:00:02"})
	if !g.Enabled || !slices.Equal(g.Domains, []string{"cdn.example.net", "example.com"}) {
		t.Fatalf("domains %v", g.Domains)
	}
	if !slices.Equal(g.CIDRs, []string{"198.51.100.0/24", "203.0.113.9"}) {
		t.Fatalf("cidrs %v", g.CIDRs)
	}
	if !slices.Equal(g.Exempt, []string{"aa:bb:cc:00:00:01"}) || !slices.Equal(g.ForceDNS, []string{"aa:bb:cc:00:00:02"}) {
		t.Fatalf("macs %v %v", g.Exempt, g.ForceDNS)
	}
}

func TestBlockConf(t *testing.T) {
	if blockConf(GlobalBlock{Enabled: false, Domains: []string{"example.com"}}) != "" {
		t.Error("disabled list wrote a file")
	}
	if blockConf(GlobalBlock{Enabled: true, CIDRs: []string{"203.0.113.0/24"}}) != "" {
		t.Error("IP-only list wrote a file")
	}
	c := blockConf(GlobalBlock{Enabled: true, Domains: []string{"example.com", "example.net"}})
	for _, want := range []string{"address=/example.com/#\n", "address=/example.net/#\n", "address=/" + probeName + "/127.0.0.1\n",
		// the built-in ways around the router's DNS are switched off while blocking is on
		"local=/use-application-dns.net/\n", "local=/mask.icloud.com/\n", "local=/mask-h2.icloud.com/\n"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in\n%s", want, c)
		}
	}
}

func TestBypassConf(t *testing.T) {
	dns := Section{"noresolv": "1", "server": []any{"127.0.0.1#5342", "/corp.example/192.168.1.53"},
		"local": "/lan/", "domain": "lan", "address": "/nas.example.com/192.168.1.20"}
	c := bypassConfFor(dns, "192.168.1.1", "/var/log/owp-dns.log", true)
	for _, want := range []string{
		"port=5354\n", "listen-address=192.168.1.1\n", "bind-interfaces\n", "no-resolv\n",
		"server=127.0.0.1#5342\n", "server=/corp.example/192.168.1.53\n", "address=/nas.example.com/192.168.1.20\n",
		"server=/lan/127.0.0.1#53\n", "server=/in-addr.arpa/127.0.0.1#53\n", "log-facility=/var/log/owp-dns.log\n", "user=dnsmasq\n",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in\n%s", want, c)
		}
	}
	if strings.Count(c, "server=/lan/") != 1 {
		t.Error("local domain listed twice")
	}
	if strings.Contains(c, "owp-block") || strings.Contains(c, "conf-dir") {
		t.Error("entrance must not read the blocking file")
	}
	c = bypassConfFor(Section{"port": "5300"}, "192.168.1.1", "", false)
	if !strings.Contains(c, "resolv-file=/tmp/resolv.conf.d/resolv.conf.auto\n") || !strings.Contains(c, "server=/in-addr.arpa/127.0.0.1#5300\n") {
		t.Errorf("resolv / port:\n%s", c)
	}
	if strings.Contains(c, "user=") || strings.Contains(c, "log-queries") {
		t.Errorf("unexpected options:\n%s", c)
	}
}

func TestGlobalRules(t *testing.T) {
	const a, b, c = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03"
	g := GlobalBlock{Enabled: true, Domains: []string{"example.com"}, CIDRs: []string{"203.0.113.0/24"},
		Exempt: []string{a, b}, ForceDNS: []string{b, c}}

	fwd, nat := globalRules(g, "192.168.1.1", true, nil)
	has := func(list []string, s string) bool { return slices.Contains(list, s) }
	// exempt devices skip the IP set; everyone else is refused
	if !has(fwd, "-m mac --mac-source "+a+" -m set --match-set owp_gb dst -j RETURN") || !has(fwd, "-m set --match-set owp_gb dst -j REJECT") {
		t.Errorf("fwd %v", fwd)
	}
	if slices.Index(fwd, "-m mac --mac-source "+a+" -m set --match-set owp_gb dst -j RETURN") > slices.Index(fwd, "-m set --match-set owp_gb dst -j REJECT") {
		t.Error("exemption must come before the reject")
	}
	// exempt, not forced: only its lookups to the router go to the entrance
	if !has(nat, "-m mac --mac-source "+a+" -d 192.168.1.1 -p udp --dport 53 -j DNAT --to-destination 192.168.1.1:5354") {
		t.Errorf("exempt nat %v", nat)
	}
	// exempt and forced: every lookup goes to the entrance
	if !has(nat, "-m mac --mac-source "+b+" -p udp --dport 53 -j DNAT --to-destination 192.168.1.1:5354") {
		t.Errorf("exempt+forced nat %v", nat)
	}
	// forced only: to the home DNS, DoT refused
	if !has(nat, "-m mac --mac-source "+c+" -p tcp --dport 53 -j DNAT --to-destination 192.168.1.1:53") || !has(fwd, "-m mac --mac-source "+c+" -p tcp --dport 853 -j REJECT") {
		t.Errorf("forced %v %v", nat, fwd)
	}

	// entrance down: nobody is sent to it
	_, nat = globalRules(g, "192.168.1.1", false, nil)
	for _, r := range nat {
		if strings.Contains(r, ":5354") {
			t.Errorf("rule to a dead entrance: %s", r)
		}
	}
	if !has(nat, "-m mac --mac-source "+b+" -p udp --dport 53 -j DNAT --to-destination 192.168.1.1:53") {
		t.Errorf("forced fallback %v", nat)
	}

	// a device's own policy already redirects its DNS: no second rule
	_, nat = globalRules(g, "192.168.1.1", true, map[string]bool{c: true, a: true})
	for _, r := range nat {
		if strings.Contains(r, c) || strings.Contains(r, a) {
			t.Errorf("duplicate rule %s", r)
		}
	}

	// paused or empty: nothing at all
	if f, n := globalRules(GlobalBlock{Enabled: false, Domains: []string{"example.com"}, ForceDNS: []string{c}}, "192.168.1.1", true, nil); len(f)+len(n) != 0 {
		t.Error("paused list still has rules")
	}
	// domains only: no IP-set rules
	if f, _ := globalRules(GlobalBlock{Enabled: true, Domains: []string{"example.com"}}, "192.168.1.1", true, nil); len(f) != 0 {
		t.Errorf("set rules without ranges %v", f)
	}
}

func TestParseBypass(t *testing.T) {
	ct := `ipv4     2 udp      17 25 src=192.168.1.101 dst=198.51.100.53 sport=40000 dport=53 src=198.51.100.53 dst=192.168.1.101 sport=53 dport=40000 mark=0 zone=0 use=2
ipv4     2 udp      17 25 src=192.168.1.102 dst=192.168.1.1 sport=40001 dport=53 src=192.168.1.1 dst=192.168.1.102 sport=53 dport=40001 mark=0 zone=0 use=2
ipv4     2 udp      17 25 src=192.168.1.103 dst=198.51.100.53 sport=40002 dport=53 src=192.168.1.1 dst=192.168.1.103 sport=53 dport=40002 mark=0 zone=0 use=2
ipv4     2 tcp      6 100 ESTABLISHED src=192.168.1.104 dst=203.0.113.9 sport=40003 dport=853 src=203.0.113.9 dst=192.168.1.104 sport=853 dport=40003 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 100 ESTABLISHED src=192.168.1.105 dst=203.0.113.9 sport=40004 dport=443 src=203.0.113.9 dst=192.168.1.105 sport=443 dport=40004 [ASSURED] mark=0 use=1
ipv4     2 udp      17 25 src=192.168.1.1 dst=198.51.100.53 sport=40005 dport=53 src=198.51.100.53 dst=192.168.1.1 sport=53 dport=40005 mark=0 use=2
ipv4     2 udp      17 25 src=192.168.1.106 dst=192.168.1.53 sport=40006 dport=53 src=192.168.1.53 dst=192.168.1.106 sport=53 dport=40006 mark=0 use=2
ipv4     2 udp      17 25 src=172.17.0.2 dst=198.51.100.53 sport=40007 dport=53 src=198.51.100.53 dst=203.0.113.2 sport=53 dport=40007 mark=0 use=2
`
	got := parseBypass(strings.NewReader(ct), netip.MustParsePrefix("192.168.1.0/24"), netip.MustParseAddr("192.168.1.1"))
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if o := got["192.168.1.101"]; o.DNS != "198.51.100.53" || o.Port != 53 {
		t.Errorf("plain DNS %+v", o)
	}
	if o := got["192.168.1.104"]; o.DNS != "203.0.113.9" || o.Port != 853 {
		t.Errorf("DoT %+v", o)
	}
}

// The home's dnsmasq and the exempt entrance both number their queries from 1
// and write the same log: their lines must not be mixed up.
func TestDNSLogTwoInstances(t *testing.T) {
	d := NewDNSLog("", nil)
	for _, l := range []string{
		"Dec  7 12:00:01 dnsmasq[100]: 7 192.168.1.10/5000 query[A] a.example.com from 192.168.1.10",
		"Dec  7 12:00:01 dnsmasq[200]: 7 192.168.1.20/5001 query[A] b.example.net from 192.168.1.20",
		"Dec  7 12:00:01 dnsmasq[100]: 7 192.168.1.10/5000 reply a.example.com is 198.51.100.1",
		"Dec  7 12:00:01 dnsmasq[200]: 7 192.168.1.20/5001 reply b.example.net is 203.0.113.1",
	} {
		d.handle(l)
	}
	if n := d.Lookup("192.168.1.10", "198.51.100.1"); n != "a.example.com" {
		t.Errorf("home instance: %q", n)
	}
	if n := d.Lookup("192.168.1.20", "203.0.113.1"); n != "b.example.net" {
		t.Errorf("entrance: %q", n)
	}
}
