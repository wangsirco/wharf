package panel

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGlobalBlockSave(t *testing.T) {
	a, fa, su := berthApp(t)
	fa.uci["owpdev"] = map[string]Section{}
	raw, _ := json.Marshal(GlobalBlock{Enabled: true, Targets: []string{"domain:Example.com", "ip:203.0.113.0/24", "domain:example.com"},
		Exempt: []string{"AA:BB:CC:00:00:01"}, ForceDNS: []string{"aa:bb:cc:00:00:02"}})
	if _, err := runGlobalBlock(a, actor{user: su}, raw); err != nil {
		t.Fatal(err)
	}
	s := fa.uci["owpdev"][globalBlockSection]
	if s == nil || s[".type"] != "global" || s["enabled"] != "1" {
		t.Fatalf("section %v", s)
	}
	if got := optList(s, "domain"); len(got) != 1 || got[0] != "example.com" {
		t.Errorf("domains %v", got)
	}
	if got := optList(s, "cidr"); len(got) != 1 || got[0] != "203.0.113.0/24" {
		t.Errorf("cidrs %v", got)
	}
	if got := optList(s, "exempt"); len(got) != 1 || got[0] != "aa:bb:cc:00:00:01" {
		t.Errorf("exempt %v", got)
	}
	if got := optList(s, "target"); len(got) != 2 {
		t.Errorf("targets not de-duplicated: %v", got)
	}

	// emptied and paused: the section goes away
	raw, _ = json.Marshal(GlobalBlock{Enabled: false})
	if _, err := runGlobalBlock(a, actor{user: su}, raw); err != nil {
		t.Fatal(err)
	}
	if fa.uci["owpdev"][globalBlockSection] != nil {
		t.Error("empty paused list left a section behind")
	}
}

func TestGlobalBlockGuards(t *testing.T) {
	a, fa, su := berthApp(t)
	fa.uci["owpdev"] = map[string]Section{}
	try := func(g GlobalBlock) error {
		raw, _ := json.Marshal(g)
		_, err := prepareGlobalBlock(a, su, raw)
		return err
	}
	if err := try(GlobalBlock{Enabled: true, Targets: []string{"domain:gstatic.com"}}); err == nil || !strings.Contains(err.Error(), "联网") {
		t.Errorf("connectivity check host accepted: %v", err)
	}
	name := a.localPanelName()
	if i := strings.Index(name, "."); i > 0 {
		if err := try(GlobalBlock{Enabled: true, Targets: []string{"domain:" + name}}); err == nil || !strings.Contains(err.Error(), "面板") {
			t.Errorf("panel's own name accepted: %v", err)
		}
	}
	if err := try(GlobalBlock{Enabled: true, Exempt: []string{"not-a-mac"}}); err == nil {
		t.Error("bad MAC accepted")
	}
	many := make([]string, maxGlobalTargets+1)
	for i := range many {
		many[i] = "domain:x" + strings.Repeat("y", i%5) + string(rune('a'+i%26)) + ".example.com"
	}
	if err := try(GlobalBlock{Enabled: true, Targets: many}); err == nil {
		t.Error("over the limit accepted")
	}
	// access control alone is not enough: the list touches everyone
	admin := &User{ID: 9, Role: RoleAdmin, Perms: []string{"access.manage"}}
	raw, _ := json.Marshal(GlobalBlock{Enabled: true, Targets: []string{"domain:example.com"}})
	if _, err := prepareGlobalBlock(a, admin, raw); err == nil {
		t.Error("admin without network.manage could set the whole-home list")
	}
	admin.Perms = append(admin.Perms, "network.manage")
	if _, err := prepareGlobalBlock(a, admin, raw); err != nil {
		t.Errorf("admin with both permissions: %v", err)
	}
}

// When the router's DNS refuses the new list, the stored list goes back too.
func TestGlobalBlockRollback(t *testing.T) {
	a, fa, su := berthApp(t)
	fa.uci["owpdev"] = map[string]Section{}
	raw, _ := json.Marshal(GlobalBlock{Enabled: true, Targets: []string{"domain:example.com"}})
	if _, err := runGlobalBlock(a, actor{user: su}, raw); err != nil {
		t.Fatal(err)
	}
	fa.failOwpdev = true
	raw, _ = json.Marshal(GlobalBlock{Enabled: true, Targets: []string{"domain:example.com", "domain:example.net"}})
	if _, err := runGlobalBlock(a, actor{user: su}, raw); err == nil {
		t.Fatal("error not passed on")
	}
	if got := optList(fa.uci["owpdev"][globalBlockSection], "domain"); len(got) != 1 || got[0] != "example.com" {
		t.Errorf("list not rolled back: %v", got)
	}
}
