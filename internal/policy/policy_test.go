package policy

import (
	"net/url"
	"strings"
	"testing"
)

const cfg = `{"services":{"notes":"http://127.0.0.1:18182","other":"http://127.0.0.1:18183"},"rules":[
 {"service":"notes","method":"GET","path":"/notes","scope":"notes:read"},
 {"service":"notes","method":"POST","path":"/notes","scope":"notes:write"},
 {"service":"notes","method":"DELETE","path":"/notes","scope":"notes:admin","approve":true},
 {"service":"other","method":"*","path":"/","scope":"other:all"}]}`

func load(t *testing.T) *Policy {
	t.Helper()
	p, err := Load(strings.NewReader(cfg))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMatch(t *testing.T) {
	p := load(t)
	cases := []struct {
		svc, method, path, scope string
		approve, ok              bool
	}{
		{"notes", "GET", "/notes", "notes:read", false, true},
		{"notes", "GET", "/notes/1", "notes:read", false, true},
		{"notes", "GET", "/notesx", "", false, false},
		{"notes", "GET", "/", "", false, false},
		{"notes", "PUT", "/notes", "", false, false},
		{"notes", "POST", "/notes", "notes:write", false, true},
		{"notes", "DELETE", "/notes/1", "notes:admin", true, true},
		{"other", "PATCH", "/anything", "other:all", false, true},
		{"nope", "GET", "/notes", "", false, false},
	}
	for _, c := range cases {
		r, ok := p.Match(c.svc, c.method, c.path)
		if ok != c.ok || r.Scope != c.scope || r.Approve != c.approve {
			t.Errorf("%s %s %s: got %+v %v", c.svc, c.method, c.path, r, ok)
		}
	}
	if u, ok := p.URL("notes"); !ok || u.Host != "127.0.0.1:18182" {
		t.Fatal("URL lookup")
	}
}

func TestLoadRejects(t *testing.T) {
	bad := []string{
		`{"services":{"Notes":"http://x"},"rules":[]}`,
		`{"services":{"n":"ftp://x"},"rules":[]}`,
		`{"services":{"n":"http://"},"rules":[]}`,
		`{"services":{"n":"http://x"},"rules":[{"service":"m","method":"GET","path":"/","scope":"s"}]}`,
		`{"services":{"n":"http://x"},"rules":[{"service":"n","method":"get","path":"/","scope":"s"}]}`,
		`{"services":{"n":"http://x"},"rules":[{"service":"n","method":"GET","path":"/a/../b","scope":"s"}]}`,
		`{"services":{"n":"http://x"},"rules":[{"service":"n","method":"GET","path":"a","scope":"s"}]}`,
		`{"services":{"n":"http://x"},"rules":[{"service":"n","method":"GET","path":"/","scope":"S S"}]}`,
		`{"services":{"n":"http://x"},"rules":[],"extra":1}`,
	}
	for _, b := range bad {
		if _, err := Load(strings.NewReader(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}

func TestCleanPath(t *testing.T) {
	ok := map[string]string{"/notes": "/notes", "/notes/1": "/notes/1", "/notes/a%20b": "/notes/a b",
		"/notes/a@b": "/notes/a@b", "/notes/caf%C3%A9": "/notes/café", "/notes/a%28b%29": "/notes/a(b)"}
	for in, want := range ok {
		u, _ := url.Parse(in)
		if got, err := CleanPath(u); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"/notes/../admin", "/notes/./x", "/notes%2F..%2Fadmin", "//notes", "/notes//x", `/a\b`, "/a%00",
		// A servlet container drops ";params" from each segment, then resolves dot segments.
		"/notes/..;/admin", "/notes;x", "/notes/x/..;/locked", "/notes/locked;v=1", "/notes/a%3Bb",
		// Another spelling than Go's: an escape it would not write, lowercase hex, a byte it would escape.
		"/notes/a%40b", "/notes/caf%c3%a9", "/notes/a(b)"} {
		u, err := url.Parse(in)
		if err != nil {
			continue
		}
		if got, err := CleanPath(u); err == nil {
			t.Errorf("%s: accepted as %q", in, got)
		}
	}
	if _, err := CleanPath(&url.URL{Opaque: "x"}); err == nil {
		t.Error("empty path accepted")
	}
}
