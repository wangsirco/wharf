package panel

import "testing"

func TestPlausibleModel(t *testing.T) {
	for m, want := range map[string]bool{"0,1,2": false, "": false, "1": false, " 7 ": false, "CFI-1216A": true, "Nest Audio": true, "小米摄像头": true} {
		if got := plausibleModel(m); got != want {
			t.Errorf("plausibleModel(%q) = %v, want %v", m, got, want)
		}
	}
}
