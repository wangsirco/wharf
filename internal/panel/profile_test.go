package panel

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/wangsirco/wharf/internal/rules"
)

// identify must work on a zero identCache (regression: nil map panic left the lock held).
func TestIdentifyZeroCache(t *testing.T) {
	m, err := rules.Default("")
	if err != nil {
		t.Fatal(err)
	}
	a := &App{geo: NewGeo(t.TempDir()), rules: m}
	for i := 0; i < 2; i++ {
		if got := a.identify("rr1---sn-x.googlevideo.com", "142.250.66.206"); got.Service != "YouTube" || got.Category != "视频" {
			t.Fatalf("got %+v", got)
		}
	}
	if got := a.identify("", "198.51.100.7"); got.Category != "其他" {
		t.Fatalf("unknown target: %+v", got)
	}
	a.idc.reset()
	_ = a.identify("example.com", "")
}

// The profile must carry the subcategories it computes (regression: the field was never sent,
// so "细分类别" stayed empty on every device).
func TestProfileSendsSubcategories(t *testing.T) {
	m, err := rules.Default("")
	if err != nil {
		t.Fatal(err)
	}
	db, err := OpenDB(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := &App{db: db, geo: NewGeo(t.TempDir()), rules: m}
	h := time.Now().Unix() / 3600 * 3600
	for d, n := range map[string]int{"github.com": 30, "rr1---sn-x.googlevideo.com": 10} {
		if _, err := db.Exec(`INSERT INTO dns_hour(hour, mac, domain, count, blocked) VALUES(?,?,?,?,0)`, h, "aa:bb:cc:00:00:01", d, n); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{"range=24h", "range=24h&category=" + url.QueryEscape("开发")} {
		r := httptest.NewRequest("GET", "/api/devices/aa:bb:cc:00:00:01/profile?"+q, nil)
		r.SetPathValue("mac", "aa:bb:cc:00:00:01")
		w := httptest.NewRecorder()
		a.handleDeviceProfile(w, r)
		var out struct {
			Subs  []agg `json:"subcategories"`
			SubsR []agg `json:"subcategories_by_req"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v %s", q, err, w.Body)
		}
		found := false
		for _, s := range out.SubsR {
			if s.Name == "代码托管" && s.Category == "开发" && s.Requests == 30 {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: no 开发 → 代码托管 in %+v", q, out.SubsR)
		}
	}
}
