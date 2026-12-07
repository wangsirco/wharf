package panel

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func loginFrom(a *App, ip, password string) int {
	r := httptest.NewRequest("POST", "https://wharf.lan/api/login", strings.NewReader(`{"username":"alex","password":"`+password+`"}`))
	r.Host = "wharf.lan"
	r.RemoteAddr = ip + ":40000"
	w := httptest.NewRecorder()
	a.handleLogin(w, r)
	return w.Code
}

// A stranger guessing the password from outside must not lock the owner out at home.
func TestStrangerCannotLockOutLAN(t *testing.T) {
	a, _ := loginModeApp(t)
	for i := 0; i < 60; i++ {
		loginFrom(a, "203.0.113.9", "guess")
	}
	if c := loginFrom(a, "203.0.113.9", "correct-horse"); c != 429 {
		t.Fatalf("the guessing address is still allowed: %d", c)
	}
	if c := loginFrom(a, "198.51.100.7", "correct-horse"); c != 429 {
		t.Fatalf("another outside address skips the account lock: %d", c)
	}
	if c := loginFrom(a, "192.168.1.20", "correct-horse"); c != 200 {
		t.Fatalf("home is locked out too: %d", c)
	}
}

// Guessing from inside the home is still limited per address.
func TestLANGuessingIsStillLimited(t *testing.T) {
	a, _ := loginModeApp(t)
	for i := 0; i < 60; i++ {
		loginFrom(a, "192.168.1.30", "guess")
	}
	if c := loginFrom(a, "192.168.1.30", "correct-horse"); c != 429 {
		t.Fatalf("LAN guessing is unlimited: %d", c)
	}
}

// Sign-in attempts anyone can start must not pile up without end.
func TestPasskeyFlowsAreBounded(t *testing.T) {
	for i := 0; i < pkFlowMax+500; i++ {
		pkPut(pkFlow{})
	}
	pkFlows.Lock()
	n := len(pkFlows.m)
	pkFlows.Unlock()
	if n > pkFlowMax {
		t.Fatalf("%d flows kept", n)
	}
	id := pkPut(pkFlow{uid: 7})
	if f, ok := pkTake(id); !ok || f.uid != 7 {
		t.Fatal("the newest flow was dropped")
	}
}
