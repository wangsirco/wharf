package proxyfront

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestSplit: the panel's names reach the panel (with a PROXY header), the rest the router page.
func TestSplit(t *testing.T) {
	got := make(chan string, 4)
	listen := func(tag string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				b := make([]byte, 12)
				_, _ = io.ReadFull(c, b)
				if string(b) == "\r\n\r\n\x00\r\nQUIT\n" {
					got <- tag + "+proxy"
				} else {
					got <- tag
				}
				c.Close()
			}
		}()
		return ln.Addr().String()
	}
	s := &Split{Panel: listen("panel"), Other: listen("luci")}
	s.SetNames([]string{"wharf.lan", "Wharf.Example.com"})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go s.Serve(ln)
	for name, want := range map[string]string{"wharf.lan": "panel+proxy", "wharf.example.com": "panel+proxy", "other.lan": "luci", "": "luci"} {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true})
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		go func() { _ = tc.Handshake() }()
		select {
		case g := <-got:
			if g != want {
				t.Errorf("%q went to %s, want %s", name, g, want)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%q: nothing arrived", name)
		}
		c.Close()
	}
}

// An idle connection is closed after IdleTimeout instead of being held forever.
func TestSplitIdle(t *testing.T) {
	old := IdleTimeout
	IdleTimeout = 300 * time.Millisecond
	defer func() { IdleTimeout = old }()
	back, _ := net.Listen("tcp", "127.0.0.1:0")
	defer back.Close()
	go func() {
		for {
			c, err := back.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); c.Close() }() // a backend that never closes first
		}
	}()
	s := &Split{Panel: back.Addr().String(), Other: back.Addr().String()}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go s.Serve(ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n")) // plain: goes to Other
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("idle connection not closed: %v", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

type flakyLn struct {
	net.Listener
	n int
}

func (f *flakyLn) Accept() (net.Conn, error) {
	if f.n++; f.n <= 3 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: errEMFILE}
	}
	return f.Listener.Accept()
}

var errEMFILE = &net.AddrError{Err: "too many open files"}

// The splitter and the WAN front keep serving after "too many open files".
func TestServeSurvivesAcceptErrors(t *testing.T) {
	back, _ := net.Listen("tcp", "127.0.0.1:0")
	defer back.Close()
	arrived := make(chan struct{}, 2)
	go func() {
		for {
			c, err := back.Accept()
			if err != nil {
				return
			}
			arrived <- struct{}{}
			c.Close()
		}
	}()
	for _, serve := range []func(net.Listener) error{
		(&Split{Panel: back.Addr().String(), Other: back.Addr().String()}).Serve,
		(&front{cfg: Config{Fallback: back.Addr().String()}}).serve,
	} {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		go serve(&flakyLn{Listener: ln})
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			t.Fatal("stopped serving after accept errors")
		}
		c.Close()
		ln.Close()
	}
}

// http://<panel name> is sent to https; LuCI by IP and other names pass through untouched.
func TestSplitHTTP(t *testing.T) {
	back, _ := net.Listen("tcp", "127.0.0.1:0")
	defer back.Close()
	go http.Serve(back, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte("luci " + r.Method + " " + r.Host + r.RequestURI + " " + string(b)))
	}))
	s := &Split{Other: back.Addr().String(), Redirect: true}
	s.SetNames([]string{"wharf.lan", "wharf.example.com"})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go s.Serve(ln)
	big := strings.Repeat("x", 100<<10) // larger than what is read to see the Host
	for _, c := range []struct{ method, host, path, body, loc, want string }{
		{"GET", "wharf.example.com", "/", "", "https://wharf.example.com/", ""},
		{"GET", "Wharf.Example.com:80", "/devices?type=a", "", "https://wharf.example.com/devices?type=a", ""},
		{"GET", "wharf.lan", "//evil.example/x", "", "https://wharf.lan//evil.example/x", ""},
		{"GET", "192.168.1.1", "/cgi-bin/luci/", "", "", "luci GET 192.168.1.1/cgi-bin/luci/ "},
		{"POST", "other.lan", "/up", big, "", "luci POST other.lan/up " + big},
	} {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", c.method, c.path, c.host, len(c.body), c.body)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s%s: %v", c.host, c.path, err)
		}
		b, _ := io.ReadAll(res.Body)
		if res.Header.Get("Location") != c.loc || (c.loc != "" && res.StatusCode != 307) || string(b) != c.want {
			t.Errorf("%s%s: %d %q, body %d bytes", c.host, c.path, res.StatusCode, res.Header.Get("Location"), len(b))
		}
		conn.Close()
	}
}
