package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
)

// Whole-home blocking: one list for every device of the home (with exempt devices),
// in the section 'owp_global' of uci config "owpdev". The agent refuses the domains
// in the router's DNS (agent/global.go). Per-device lists stay in policies.go.

const globalBlockSection = "owp_global"

type GlobalBlock struct {
	Enabled  bool     `json:"enabled"`
	Targets  []string `json:"targets"`
	Exempt   []string `json:"exempt"`
	ForceDNS []string `json:"force_dns"`
	// read-only
	Exists   bool                `json:"exists"`
	Editable bool                `json:"editable"`
	Status   *agentGlobalStatus  `json:"status"`
	Expanded *globalExpandedInfo `json:"expanded,omitempty"`
}

type globalExpandedInfo struct {
	Domains []string `json:"domains"`
	CIDRs   int      `json:"cidrs"`
}

type agentGlobalStatus struct {
	Enabled      bool   `json:"enabled"`
	Active       bool   `json:"active"`
	Domains      int    `json:"domains"`
	CIDRs        int    `json:"cidrs"`
	BypassWanted bool   `json:"bypass_wanted"`
	BypassUp     bool   `json:"bypass_up"`
	Error        string `json:"error,omitempty"`
	Offenders    []struct {
		IP   string `json:"ip"`
		MAC  string `json:"mac"`
		DNS  string `json:"dns"`
		Port int    `json:"port"`
		Seen int64  `json:"seen"`
	} `json:"offenders"`
}

const (
	maxGlobalTargets = 200
	maxGlobalExempt  = 50
	maxGlobalDomains = 5000
)

// Hosts the phones and computers of the home use to decide whether they are online:
// a whole-home list must not swallow them (the agent keeps the full list).
var connectivityHosts = []string{
	"captive.apple.com", "connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients3.google.com",
	"www.msftconnecttest.com", "www.msftncsi.com", "detectportal.firefox.com", "connect.rom.miui.com",
	"connectivitycheck.platform.hicloud.com", "wifi.vivo.com.cn",
}

func canGlobal(u *User) bool { return u.Can("access.manage") && u.Can("network.manage") }

func globalFromSection(s Section) GlobalBlock {
	return GlobalBlock{Enabled: optStr(s, "enabled") == "1", Targets: nonNil(optList(s, "target")),
		Exempt: nonNil(optList(s, "exempt")), ForceDNS: nonNil(optList(s, "force_dns")), Exists: true}
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func (a *App) loadGlobalBlock() (GlobalBlock, Section, error) {
	all, err := a.agent.UciConfig("owpdev")
	if err != nil {
		return GlobalBlock{}, nil, err
	}
	s := all[globalBlockSection]
	if s == nil || s[".type"] != "global" {
		return GlobalBlock{Enabled: true, Targets: []string{}, Exempt: []string{}, ForceDNS: []string{}}, nil, nil
	}
	return globalFromSection(s), s, nil
}

// GET /api/global-block
func (a *App) handleGlobalBlock(w http.ResponseWriter, r *http.Request) {
	g, _, err := a.loadGlobalBlock()
	if err != nil {
		jsonErr(w, 502, err.Error())
		return
	}
	g.Editable = canGlobal(currentUser(r))
	var st agentGlobalStatus
	if a.agent.Do("GET", "/v1/policy/global", nil, &st) == nil {
		g.Status = &st
	}
	if ex, err := a.expandTargets(g.Targets); err == nil {
		sort.Strings(ex.domains)
		g.Expanded = &globalExpandedInfo{Domains: ex.domains, CIDRs: len(ex.cidrs)}
	}
	writeJSON(w, 200, g)
}

func normMACs(list []string, max int, what string) ([]string, error) {
	var out []string
	for _, m := range list {
		hw, err := net.ParseMAC(strings.TrimSpace(m))
		if err != nil || len(hw) != 6 {
			return nil, fmt.Errorf("%s里有无效的 MAC：%s", what, m)
		}
		if !slices.Contains(out, hw.String()) {
			out = append(out, hw.String())
		}
	}
	if len(out) > max {
		return nil, fmt.Errorf("%s最多 %d 台", what, max)
	}
	sort.Strings(out)
	return out, nil
}

func (g *GlobalBlock) normalize() error {
	if len(g.Targets) > maxGlobalTargets {
		return fmt.Errorf("全家拦截名单最多 %d 项", maxGlobalTargets)
	}
	seen := map[string]bool{}
	var ts []string
	for _, t := range g.Targets {
		t = strings.TrimSpace(t)
		if k, v, ok := strings.Cut(t, ":"); ok && k == "domain" {
			t = "domain:" + strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "*.")
		}
		if t != "" && !seen[t] {
			seen[t] = true
			ts = append(ts, t)
		}
	}
	g.Targets = nonNil(ts)
	var err error
	if g.Exempt, err = normMACs(g.Exempt, maxGlobalExempt, "例外设备"); err != nil {
		return err
	}
	if g.ForceDNS, err = normMACs(g.ForceDNS, 256, "强制走路由器 DNS 的设备"); err != nil {
		return err
	}
	g.Exempt, g.ForceDNS = nonNil(g.Exempt), nonNil(g.ForceDNS)
	return nil
}

// guardDomains refuses names whose blocking would hurt the home in ways nobody
// means: the panel's own addresses and the online checks of phones and computers.
func (a *App) guardDomains(domains []string) error {
	covers := func(d, host string) bool { return host == d || strings.HasSuffix(host, "."+d) }
	for _, d := range domains {
		for _, h := range a.passkeyHosts() {
			if net.ParseIP(h) == nil && covers(d, h) {
				return fmt.Errorf("「%s」会挡住面板自己的地址 %s，家里就打不开面板了", d, h)
			}
		}
		for _, h := range connectivityHosts {
			if covers(d, h) {
				return fmt.Errorf("「%s」包含手机和电脑检测联网用的 %s，拦掉后设备会一直提示「没有连接互联网」", d, h)
			}
		}
	}
	return nil
}

func (a *App) prepareGlobal(u *User, raw json.RawMessage) (GlobalBlock, expanded, error) {
	var g GlobalBlock
	if json.Unmarshal(raw, &g) != nil {
		return g, expanded{}, errors.New("请求格式错误")
	}
	if !canGlobal(u) {
		return g, expanded{}, errors.New("全家拦截会影响家里所有设备，需要同时有「访问控制」和「网络设置」权限")
	}
	if err := g.normalize(); err != nil {
		return g, expanded{}, err
	}
	ex, err := a.expandTargets(g.Targets)
	if err != nil {
		return g, ex, err
	}
	if len(ex.domains) > maxGlobalDomains {
		return g, ex, fmt.Errorf("展开后的域名太多（%d 个，最多 %d 个），请减少服务", len(ex.domains), maxGlobalDomains)
	}
	if err := a.guardDomains(ex.domains); err != nil {
		return g, ex, err
	}
	return g, ex, nil
}

func globalSummary(g GlobalBlock) string {
	if !g.Enabled {
		return fmt.Sprintf("暂停全家拦截（名单保留 %d 项）", len(g.Targets))
	}
	s := fmt.Sprintf("全家拦截 %d 项", len(g.Targets))
	if len(g.Exempt) > 0 {
		s += fmt.Sprintf("，例外设备 %d 台", len(g.Exempt))
	}
	if len(g.ForceDNS) > 0 {
		s += fmt.Sprintf("，强制走路由器 DNS %d 台", len(g.ForceDNS))
	}
	return s
}

func prepareGlobalBlock(a *App, u *User, raw json.RawMessage) (string, error) {
	g, _, err := a.prepareGlobal(u, raw)
	if err != nil {
		return "", err
	}
	return globalSummary(g), nil
}

func runGlobalBlock(a *App, ac actor, raw json.RawMessage) (any, error) {
	g, ex, err := a.prepareGlobal(ac.user, raw)
	if err != nil {
		return nil, err
	}
	all, err := a.agent.UciConfig("owpdev")
	if err != nil {
		return nil, err
	}
	have := all[globalBlockSection]
	var want map[string]any
	if g.Enabled || len(g.Targets)+len(g.Exempt)+len(g.ForceDNS) > 0 {
		want = map[string]any{"enabled": boolStr(g.Enabled)}
		lists := map[string][]string{"target": g.Targets, "domain": ex.domains, "cidr": ex.cidrs, "exempt": g.Exempt, "force_dns": g.ForceDNS}
		for k, v := range lists {
			if len(v) > 0 {
				want[k] = v
			}
		}
	}
	if have == nil && want == nil {
		return nil, nil
	}
	if _, err := a.agent.Apply(sectionChanges("owpdev", globalBlockSection, "global", have, want)...); err != nil {
		// dnsmasq did not take the new list: put the stored list back as well
		if back := sectionChanges("owpdev", globalBlockSection, "global", optionsAfter(a, globalBlockSection), sectionValues(have)); len(back) > 0 {
			_, _ = a.agent.Apply(back...)
		}
		return nil, err
	}
	var after Section
	if now, err := a.agent.UciConfig("owpdev"); err == nil {
		after = now[globalBlockSection]
	}
	a.audit(ac, "global.block.save", "uci", "owpdev."+globalBlockSection, globalSummary(g), have, after, true)
	return nil, nil
}

// optionsAfter: the section as stored now (after a failed apply).
func optionsAfter(a *App, sec string) Section {
	all, err := a.agent.UciConfig("owpdev")
	if err != nil {
		return nil
	}
	return all[sec]
}

// sectionValues turns a stored section back into "want" values (nil stays nil).
func sectionValues(s Section) map[string]any {
	if s == nil {
		return nil
	}
	out := map[string]any{}
	for k, v := range optionsOf(s) {
		out[k] = v
	}
	return out
}

func init() {
	registerAction(&Action{Key: "global.block.save", Label: "设置全家拦截", Perm: "access.manage", Prepare: prepareGlobalBlock, Run: runGlobalBlock})
}
