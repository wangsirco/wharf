package proxyfront

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Port 80 next to Split's 443. Typed without https://, a browser may open
// http://wharf.lan, and uhttpd answers every name on 80 with LuCI. With Redirect set the
// first request's Host decides: the panel's names are sent to https, everything else
// (LuCI by IP, other names, anything that is not HTTP) goes on to Other unchanged.

const maxHTTPHead = 16 << 10

func (s *Split) handleHTTP(c net.Conn) {
	var seen bytes.Buffer
	br := bufio.NewReader(io.TeeReader(io.LimitReader(c, maxHTTPHead), &seen))
	req, err := http.ReadRequest(br)
	if err == nil {
		host := strings.ToLower(req.Host)
		if h, _, e := net.SplitHostPort(host); e == nil {
			host = h
		}
		host = strings.TrimSuffix(host, ".")
		if s.owns(host) {
			// temporary and not cached: the names may be handed back to the router later
			_, _ = io.WriteString(c, "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://"+host+req.URL.RequestURI()+
				"\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			c.Close()
			return
		}
	}
	if seen.Len() == 0 {
		c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	f := &front{}
	f.pipe(&peekConn{Conn: c, r: io.MultiReader(bytes.NewReader(seen.Bytes()), c)}, c, Route{Backend: s.Other})
}

func (s *Split) owns(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.names[name]
}
