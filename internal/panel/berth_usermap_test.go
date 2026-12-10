package panel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/wangsirco/wharf/internal/sign"
)

// approveCode runs the browser half of pairing and returns Wharf's one-time code.
func approveCode(t *testing.T, a *App, su *User) string {
	t.Helper()
	body := map[string]any{"berth_url": "https://berth.example.net:8443", "berth_fp": strings.Repeat("ab", 32), "code": "berth-state",
		"cb": "https://berth.example.net:8443/integrations/wharf/done", "scopes": allScopes, "expires_days": 0,
		"targets": []berthTarget{{IP: "192.168.1.20", MAC: "aa:bb:cc:00:00:20", Name: "mini"}}}
	b, _ := json.Marshal(body)
	r := asUser(httptest.NewRequest("POST", "https://wharf.lan/api/berth/pair/approve", bytes.NewReader(b)), su)
	r.Host = "wharf.lan:7080"
	w := httptest.NewRecorder()
	a.handleBerthPairApprove(w, r)
	if w.Code != 200 {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	var ap struct{ Redirect string }
	_ = json.Unmarshal(w.Body.Bytes(), &ap)
	u, _ := url.Parse(ap.Redirect)
	return u.Query().Get("code")
}

// Whoever paired on each side can open the other straight away: the Berth user who started
// pairing is mapped to the Wharf admin who allowed it, and Berth is told who that admin is.
func TestPairingMapsTheUsers(t *testing.T) {
	a, _, su := berthApp(t)
	ex, _ := json.Marshal(map[string]string{"code": approveCode(t, a, su), "token": "berth_wrf_" + strings.Repeat("7", 32), "name": "mini", "berth_user": "wang"})
	w := httptest.NewRecorder()
	a.handleBerthExchange(w, httptest.NewRequest("POST", "/api/ext/berth/v1/pair/exchange", bytes.NewReader(ex)))
	if w.Code != 200 {
		t.Fatalf("exchange: %d %s", w.Code, w.Body)
	}
	var res struct {
		WharfUser string `json:"wharf_user"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res.WharfUser != su.Username {
		t.Fatalf("Berth not told the Wharf user: %s", w.Body)
	}
	m := a.berthUserMaps()
	if len(m) != 1 || m[0].BerthUser != "wang" || m[0].UserID != su.ID {
		t.Fatalf("map %+v", m)
	}
}

// An older Berth that sends no user still pairs; nothing is mapped and nothing breaks.
func TestPairingWithoutBerthUser(t *testing.T) {
	a, _, su := berthApp(t)
	pair(t, a, su, allScopes)
	if m := a.berthUserMaps(); len(m) != 0 {
		t.Fatalf("map %+v", m)
	}
}

// A user name that is not a plain name is not stored.
func TestPairingIgnoresOddBerthUser(t *testing.T) {
	a, _, su := berthApp(t)
	ex, _ := json.Marshal(map[string]string{"code": approveCode(t, a, su), "token": "berth_wrf_" + strings.Repeat("7", 32), "name": "mini", "berth_user": "a b/c"})
	w := httptest.NewRecorder()
	a.handleBerthExchange(w, httptest.NewRequest("POST", "/api/ext/berth/v1/pair/exchange", bytes.NewReader(ex)))
	if w.Code != 200 {
		t.Fatalf("exchange: %d %s", w.Code, w.Body)
	}
	if m := a.berthUserMaps(); len(m) != 0 {
		t.Fatalf("odd name stored: %+v", m)
	}
}

// Opening Berth sends the Berth user Wharf has on record, so Berth need not keep its own list;
// with none on record and Berth refusing, the message says where to set it.
func TestOpenBerthSendsMappedUser(t *testing.T) {
	a, _, su := berthApp(t)
	_, out := pair(t, a, su, allScopes)
	var mu sync.Mutex
	var ticket string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if _, err := sign.CheckPrefixed(r, "X-Wharf", sign.DeriveKey(out), body); err != nil {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/ext/wharf/v1/ping":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/api/ext/wharf/v1/sso/ticket":
			mu.Lock()
			ticket = string(body)
			mu.Unlock()
			if !strings.Contains(string(body), `"berth_user"`) {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"没有对应的用户"}`))
				return
			}
			_, _ = w.Write([]byte(`{"url":"https://` + r.Host + `/sso?t=1"}`))
		}
	}))
	defer srv.Close()
	h := sha256.Sum256(srv.Certificate().Raw)
	_, _ = a.db.Exec(`UPDATE berth_link SET url=?, urls=?, cert_fp=?`, srv.URL, mustJSON([]string{srv.URL}), hex.EncodeToString(h[:]))
	berthClientHook = func(fp string) *http.Client { return srv.Client() }
	defer func() { berthClientHook = nil }()

	open := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.handleBerthSSOOut(w, asUser(httptest.NewRequest("POST", "/api/berth/sso", strings.NewReader(`{}`)), su))
		return w
	}
	w := open()
	if w.Code == 200 || !strings.Contains(w.Body.String(), "Berth 泊位") {
		t.Fatalf("no mapping: %d %s", w.Code, w.Body)
	}
	_, _ = a.db.Exec(`INSERT INTO berth_user_map(berth_user, wharf_user_id) VALUES('wang',?)`, su.ID)
	w = open()
	mu.Lock()
	sent := ticket
	mu.Unlock()
	if w.Code != 200 || !strings.Contains(sent, `"berth_user":"wang"`) || !strings.Contains(sent, `"wharf_user":"root"`) {
		t.Fatalf("with mapping: %d %s, sent %s", w.Code, w.Body, sent)
	}
}
