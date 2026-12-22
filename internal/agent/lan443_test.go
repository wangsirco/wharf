package agent

import "testing"

func TestLANRedirect(t *testing.T) {
	get := func(cur map[string]any, want bool) string {
		out := ""
		for _, c := range lanRedirect(cur, lan80Section, "n", "192.168.1.1", "80", lan80Port, want) {
			out += c.Op + " "
		}
		return out
	}
	ok := map[string]any{"src_dip": "192.168.1.1", "dest_port": lan80Port}
	moved := map[string]any{"src_dip": "192.168.1.2", "dest_port": lan80Port}
	for _, c := range []struct {
		cur  map[string]any
		want bool
		ops  string
	}{{nil, true, "add "}, {ok, true, ""}, {moved, true, "delete add "}, {ok, false, "delete "}, {nil, false, ""}} {
		if g := get(c.cur, c.want); g != c.ops {
			t.Errorf("cur %v want %v: %q, expected %q", c.cur, c.want, g, c.ops)
		}
	}
}
