// Package policy maps a request (service, method, path) to the one scope it needs and whether a human must approve it.
// Anything no rule matches is denied.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Rule grants requests whose method and path match to tokens holding Scope.
type Rule struct {
	Service string `json:"service"`
	Method  string `json:"method"` // an HTTP method, or "*"
	Path    string `json:"path"`   // a prefix on segment boundaries: "/notes" matches "/notes" and "/notes/1", not "/notesx"
	Scope   string `json:"scope"`
	Approve bool   `json:"approve,omitempty"` // each matching request waits for a human
}

// Policy is the whole config file.
type Policy struct {
	Services map[string]string `json:"services"` // name to base URL
	Rules    []Rule            `json:"rules"`
	urls     map[string]*url.URL
}

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	scopeRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,63}$`)
	methodRe = regexp.MustCompile(`^([A-Z]{3,7}|\*)$`)
)

// ValidScope reports whether s is a well-formed scope name.
func ValidScope(s string) bool { return scopeRe.MatchString(s) }

// Load parses and checks a policy.
func Load(r io.Reader) (*Policy, error) {
	var p Policy
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return nil, err
	}
	p.urls = map[string]*url.URL{}
	for name, raw := range p.Services {
		u, err := url.Parse(raw)
		if !nameRe.MatchString(name) || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" {
			return nil, fmt.Errorf("service %q: bad name or url %q", name, raw)
		}
		p.urls[name] = u
	}
	for i, r := range p.Rules {
		if _, ok := p.urls[r.Service]; !ok {
			return nil, fmt.Errorf("rule %d: unknown service %q", i, r.Service)
		}
		if !methodRe.MatchString(r.Method) || !ValidScope(r.Scope) || !strings.HasPrefix(r.Path, "/") || path.Clean(r.Path) != r.Path {
			return nil, fmt.Errorf("rule %d: bad method, scope or path", i)
		}
	}
	return &p, nil
}

// URL is the base URL of a service.
func (p *Policy) URL(service string) (*url.URL, bool) { u, ok := p.urls[service]; return u, ok }

// Match returns the first rule for the request. path must already be clean (see CleanPath).
func (p *Policy) Match(service, method, path string) (Rule, bool) {
	for _, r := range p.Rules {
		if r.Service != service || (r.Method != "*" && r.Method != method) {
			continue
		}
		if r.Path == "/" || path == r.Path || strings.HasPrefix(path, r.Path+"/") {
			return r, true
		}
	}
	return Rule{}, false
}

// ErrPath marks a path the broker won't forward.
var ErrPath = errors.New("bad_path")

// CleanPath returns the path that policy checks and that the broker forwards, so the two can never differ. It refuses
// escaped slashes, dot segments and ';' instead of resolving them, because the upstream might resolve them differently:
// a servlet container drops ";params" from each segment, then resolves dot segments, so "/a/..;/b" reaches "/b".
func CleanPath(u *url.URL) (string, error) {
	p := u.Path
	if u.RawPath != "" || p == "" || p[0] != '/' || strings.Contains(p, "//") || strings.ContainsAny(p, "\\\x00;") {
		return "", ErrPath
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", ErrPath
		}
	}
	return p, nil
}
