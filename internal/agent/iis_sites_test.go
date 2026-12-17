package agent

import (
	"reflect"
	"testing"
)

func TestParseIISSites(t *testing.T) {
	out := `[{"site":"Default Web Site","info":"*:443:","flags":0},{"site":"Shop","info":"[::1]:8443:shop.example.ch","flags":1},{"site":"Intranet","info":"","flags":0}]`
	got, err := parseIISSites(out)
	if err != nil {
		t.Fatal(err)
	}
	want := []IISBinding{
		{Site: "Default Web Site", Port: 443},
		{Site: "Shop", IP: "::1", Port: 8443, Host: "shop.example.ch", SNI: true},
		{Site: "Intranet"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	for _, bad := range []string{`{"site":"x"}`, `[{"site":"x","info":"nonsense","flags":0}]`, `[{"site":"x","info":"*:99999:","flags":0}]`} {
		if _, err := parseIISSites(bad); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
}
