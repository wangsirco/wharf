package panel

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// POST /api/client-error — a page crashed in the browser; the stack goes to the system
// log (logread) so a blank page can be traced afterwards.
func (a *App) handleClientError(w http.ResponseWriter, r *http.Request) {
	if a.beacons.blocked("err:" + currentUser(r).Username) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	a.beacons.record("err:" + currentUser(r).Username)
	var req struct {
		Path, Message, Stack, Component, Agent string
	}
	_ = readJSON(r, &req)
	clean := func(s string, n int) string { return strings.ReplaceAll(truncate(s, n), "\n", " ⏎ ") }
	log.Printf("ui error: user=%s path=%s agent=%q msg=%q stack=%q at=%q", currentUser(r).Username, clean(req.Path, 200),
		clean(req.Agent, 300), clean(req.Message, 500), clean(req.Stack, 2000), clean(req.Component, 1500))
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/beacon  (public) — the SPA sends this on every page load.
// The server time is the access time; the browser reports its own clock and timezone.
func (a *App) handleBeacon(w http.ResponseWriter, r *http.Request) {
	ip := a.clientIP(r)
	if a.beacons.blocked("b:" + ip) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	a.beacons.record("b:" + ip)

	var req struct {
		TZ        string `json:"tz"`         // Intl.DateTimeFormat().resolvedOptions().timeZone
		Offset    *int   `json:"offset"`     // minutes east of UTC (= -Date.getTimezoneOffset())
		LocalTime string `json:"local_time"` // browser local clock, ISO-like string
		Path      string `json:"path"`
		IPSB      *struct {
			IP          string `json:"ip"`
			ASN         int    `json:"asn"`
			Org         string `json:"asn_organization"`
			ISP         string `json:"isp"`
			CountryCode string `json:"country_code"`
			Country     string `json:"country"`
			Region      string `json:"region"`
			City        string `json:"city"`
			Timezone    string `json:"timezone"`
			Offset      int    `json:"offset"`
		} `json:"ipsb"`
	}
	_ = readJSON(r, &req)

	now := time.Now()
	g := a.geo.Lookup(ip)
	var ipOffset *int
	if g.TZ != "" {
		if off, ok := OffsetMinutes(g.TZ, now); ok {
			ipOffset = &off
		}
	}
	match := tzMatch(req.Offset, ipOffset)

	// ip.sb result comes from the browser and is advisory only; a different IP than
	// the one we see usually means a split-routing proxy.
	ipsb, ipsbMatch := "", ""
	if req.IPSB != nil && req.IPSB.IP != "" {
		b, _ := json.Marshal(req.IPSB)
		ipsb = truncate(string(b), 1000)
		ipsbMatch = "diff"
		switch {
		case req.IPSB.IP == ip:
			ipsbMatch = "same"
		case isPrivateIP(ip) || isCGNAT(ip):
			// a device at home: the outside sees the home's public address, never the LAN one.
			// Only a different public address means it goes out through a proxy / VPN.
			ipsbMatch = "lan"
			if home := homePublicIPs(); len(home) > 0 && !home[req.IPSB.IP] {
				ipsbMatch = "diff"
			}
		}
	}

	var uid any
	username := ""
	if s := a.loadSession(r); s != nil {
		uid, username = s.user.ID, s.user.Username
	}
	// the same person in the same browser keeps one row per half hour instead of one per page
	ua := truncate(r.UserAgent(), 300)
	if res, err := a.db.Exec(`UPDATE visitors SET ts=?, path=?, client_time=?, ipsb=?, ipsb_match=?, tz_match=? WHERE id=(
			SELECT id FROM visitors WHERE ip=? AND user_agent=? AND username=? AND blocked=0 AND ts>? ORDER BY ts DESC LIMIT 1)`,
		now.Unix(), truncate(req.Path, 200), truncate(req.LocalTime, 64), ipsb, ipsbMatch, match,
		ip, ua, username, now.Unix()-1800); err == nil {
		if n, _ := res.RowsAffected(); n > 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	_, _ = a.db.Exec(`INSERT INTO visitors(ts, user_id, username, ip, asn, as_org, country, region, city, ip_tz, ip_offset, client_tz, client_offset, client_time, tz_match, user_agent, path, mac, ipsb, ipsb_match)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		now.Unix(), uid, username, ip, g.ASN, g.ASOrg, g.Country, g.Region, g.City, g.TZ, ipOffset,
		truncate(req.TZ, 64), req.Offset, truncate(req.LocalTime, 64), match, ua, truncate(req.Path, 200),
		a.lanMAC(ip), ipsb, ipsbMatch)
	w.WriteHeader(http.StatusNoContent)
}

// tzMatch compares the browser's current UTC offset with the offset of the IP's
// location. A mismatch suggests a proxy/VPN (or a traveller with an unchanged clock).
func tzMatch(client, ip *int) string {
	if client == nil || ip == nil {
		return "unknown"
	}
	if *client == *ip {
		return "match"
	}
	return "mismatch"
}

type Visitor struct {
	ID           int64  `json:"id"`
	TS           int64  `json:"ts"`
	UserID       *int64 `json:"user_id"`
	Username     string `json:"username"`
	IP           string `json:"ip"`
	ASN          int64  `json:"asn"`
	ASOrg        string `json:"as_org"`
	Country      string `json:"country"`
	Region       string `json:"region"`
	City         string `json:"city"`
	IPTZ         string `json:"ip_tz"`
	IPOffset     *int   `json:"ip_offset"`
	ClientTZ     string `json:"client_tz"`
	ClientOffset *int   `json:"client_offset"`
	ClientTime   string `json:"client_time"`
	TZMatch      string `json:"tz_match"`
	UserAgent    string `json:"user_agent"`
	Path         string `json:"path"`
	Blocked      bool   `json:"blocked"`
	Reason       string `json:"reason"`
	MAC          string `json:"mac"`
	IPSB         string `json:"ipsb"`
	IPSBMatch    string `json:"ipsb_match"`
}

// GET /api/visitors?q=&match=&before_id=&limit=
func (a *App) handleVisitors(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var conds []string
	var args []any
	if v := q.Get("q"); v != "" {
		conds = append(conds, "(ip LIKE ? OR as_org LIKE ? OR username LIKE ? OR city LIKE ?)")
		for i := 0; i < 4; i++ {
			args = append(args, "%"+v+"%")
		}
	}
	switch v := q.Get("match"); v {
	case "":
	case "blocked":
		conds = append(conds, "blocked=1")
	case "suspect":
		conds = append(conds, "(tz_match='mismatch' OR ipsb_match='diff')")
	default:
		conds = append(conds, "tz_match=?")
		args = append(args, v)
	}
	if v := strings.ToUpper(q.Get("cc")); len(v) == 2 {
		conds = append(conds, "country=?")
		args = append(args, v)
	}
	if secs := map[string]int64{"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}[q.Get("range")]; secs > 0 {
		conds = append(conds, "ts >= ?")
		args = append(args, time.Now().Unix()-secs)
	}
	if v := q.Get("before_id"); v != "" {
		conds = append(conds, "id < ?")
		args = append(args, v)
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	rows, err := a.db.Query(`SELECT id, ts, user_id, username, ip, asn, as_org, country, region, city, ip_tz, ip_offset, client_tz, client_offset, client_time, tz_match, user_agent, path, blocked, reason, mac, ipsb, ipsb_match
		FROM visitors `+where+` ORDER BY id DESC LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []Visitor{}
	for rows.Next() {
		var v Visitor
		if err := rows.Scan(&v.ID, &v.TS, &v.UserID, &v.Username, &v.IP, &v.ASN, &v.ASOrg, &v.Country, &v.Region, &v.City, &v.IPTZ, &v.IPOffset,
			&v.ClientTZ, &v.ClientOffset, &v.ClientTime, &v.TZMatch, &v.UserAgent, &v.Path, &v.Blocked, &v.Reason, &v.MAC, &v.IPSB, &v.IPSBMatch); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"items": out, "geo_ready": a.geo.Ready()})
}

// homePublicIPs: the home's public addresses as the last public-address checks saw them.
func homePublicIPs() map[string]bool {
	out := map[string]bool{}
	pubChecks.Lock()
	defer pubChecks.Unlock()
	for _, c := range pubChecks.m {
		if c == nil {
			continue
		}
		for _, ip := range []string{c.External, c.WANIP} {
			if ip != "" {
				out[ip] = true
			}
		}
	}
	return out
}

func isCGNAT(s string) bool {
	ip := net.ParseIP(s).To4()
	return ip != nil && ip[0] == 100 && ip[1]&0xc0 == 64
}
