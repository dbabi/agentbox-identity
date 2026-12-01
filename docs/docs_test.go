// The docs make claims that a program can check: what the Quickstart needs, that its commands wait for the daemon,
// how many steps the demo runs, how many KVM gate runs passed, and the times they quote. These tests read the docs and
// check those claims against go.mod, scripts/demo.sh and results/. They also check that the docs name each kind of
// change the audit chain doesn't catch.
package docs

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// number reads a count the docs give, such as "9", "nine" or "One". It returns -1 for any other word.
func number(word string) int {
	if n, err := strconv.Atoi(word); err == nil {
		return n
	}
	return slices.Index(strings.Fields("zero one two three four five six seven eight nine ten eleven twelve"), strings.ToLower(word))
}

// between returns the text in s after the first start, up to the next end. It returns "" if s has no start.
func between(s, start, end string) string {
	_, s, _ = strings.Cut(s, start)
	s, _, _ = strings.Cut(s, end)
	return s
}

// Before its first command, the Quickstart names the Go version that go.mod requires, and a C compiler for go test
// -race: on Linux, -race needs cgo, which Go turns off when no C compiler is on PATH. Before, it said Go 1.26, and
// go.mod requires 1.26.11: on an older 1.26 with GOTOOLCHAIN=local, or with no network, no go command in the
// Quickstart runs. And it named no C compiler.
func TestQuickstartPrerequisites(t *testing.T) {
	m := regexp.MustCompile(`(?m)^go (\S+)$`).FindStringSubmatch(read(t, "../go.mod"))
	if m == nil {
		t.Fatal("no go line in go.mod")
	}
	_, quick, _ := strings.Cut(read(t, "../README.md"), "\n## Quickstart\n")
	quick, _, _ = strings.Cut(quick, "```")
	for _, want := range []string{"You need Go " + m[1] + " or later", "C compiler"} {
		if !strings.Contains(quick, want) {
			t.Errorf("the Quickstart doesn't say %q before its first command", want)
		}
	}
}

// The by-hand Quickstart starts serve in the background, then runs task create, which dials svc.sock once. So the
// lines between them must wait for svc.sock. This runs them: they must go on waiting while there is no socket, and
// stop once there is one. Before, nothing waited, and task create could fail with "no such file or directory".
func TestQuickstartWaitsForDaemon(t *testing.T) {
	block := regexp.MustCompile("(?s)```sh\n([^`]*agentbox-identity serve [^`]*)```").FindStringSubmatch(read(t, "../README.md"))
	if block == nil {
		t.Fatal("no block in the README starts serve")
	}
	lines := strings.Split(block[1], "\n")
	serve := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "agentbox-identity serve ") })
	create := slices.IndexFunc(lines, func(l string) bool { return strings.Contains(l, "agentbox-identity task create ") })
	if create < serve {
		t.Fatal("task create doesn't follow serve")
	}
	var wait []string
	for _, l := range lines[serve+1 : create] {
		if l = strings.TrimSpace(l); !strings.HasSuffix(l, "&") { // not the other jobs it starts, such as upstream
			wait = append(wait, l)
		}
	}
	script := strings.Join(wait, "\n")
	// The loop gives up after 5 s on its own. Under heavy load that cap, not the socket, could end it, so lift the
	// cap: then only the socket can end the wait.
	script = strings.Replace(script, "$(seq 50)", "$(seq 6000)", 1)
	if !strings.Contains(script, `"$D/svc.sock"`) {
		t.Fatalf("nothing between serve and task create waits for $D/svc.sock: %q", script)
	}
	dir, err := os.MkdirTemp("/tmp", "agent-identity-test-") // t.TempDir is too long for sun_path on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = append(os.Environ(), "D="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("the wait ended (%v) with no socket there", err)
	case <-time.After(500 * time.Millisecond):
	}
	l, err := net.Listen("unix", filepath.Join(dir, "svc.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the wait goes on with the socket there")
	}
}

// A time in µs or ms in the docs is a measurement, so a results file must hold it, to as many digits as the doc
// gives. Before, DECISIONS gave 0.8 ms and 30 µs, and Testing-and-Gates 340 µs, from a run whose output was replaced.
// Any value in results/ will do: the test doesn't check that it is the measurement the doc names.
func TestTimesInResults(t *testing.T) {
	re := regexp.MustCompile(`(\d+(?:\.\d+)?) ?(ns|µs|ms)\b`)
	us := map[string]float64{"ns": 1e-3, "µs": 1, "ms": 1e3}
	var measured []float64 // in µs
	results, _ := filepath.Glob("../results/*.txt")
	for _, f := range results {
		for _, m := range re.FindAllStringSubmatch(read(t, f), -1) {
			v, _ := strconv.ParseFloat(m[1], 64)
			measured = append(measured, v*us[m[2]])
		}
	}
	wiki, _ := filepath.Glob("../docs/wiki/*.md")
	design, _ := filepath.Glob("../docs/design/*.md")
	for _, f := range append(append(wiki, design...), "../README.md", "../DECISIONS.md", "../STATUS.md") {
		for _, m := range re.FindAllStringSubmatch(read(t, f), -1) {
			// The digits the doc gives: "140" has two, "0.8" one, "1.06" three.
			digits := m[1]
			if !strings.Contains(digits, ".") {
				digits = strings.TrimRight(digits, "0")
			}
			n := max(len(strings.TrimLeft(strings.ReplaceAll(digits, ".", ""), "0")), 1)
			want, _ := strconv.ParseFloat(m[1], 64)
			if !slices.ContainsFunc(measured, func(v float64) bool {
				got, _ := strconv.ParseFloat(strconv.FormatFloat(v/us[m[2]], 'g', n, 64), 64)
				return got == want
			}) {
				t.Errorf("%s: no results file holds %s", f, m[0])
			}
		}
	}
}

// The README, PLAN and Testing-and-Gates quote the time from git clone to ALL PASS, and results/quickstart.txt must hold
// it. TestTimesInResults reads only µs and ms, so before, no test checked this time.
func TestQuickstartTime(t *testing.T) {
	m := regexp.MustCompile(`first success, from git clone to ALL PASS: (\d+) s`).FindStringSubmatch(read(t, "../results/quickstart.txt"))
	if m == nil {
		t.Fatal("results/quickstart.txt has no first-success line")
	}
	for _, f := range []string{"../README.md", "../docs/design/PLAN.md", "../docs/wiki/Testing-and-Gates.md"} {
		if text := strings.Join(strings.Fields(read(t, f)), " "); !strings.Contains(text, "took "+m[1]+" s") {
			t.Errorf("%s doesn't say it took the %s s that results/quickstart.txt holds", f, m[1])
		}
	}
}

// Testing-and-Gates says how many steps scripts/demo.sh runs, next to its list of the cases they cover. Before, it said
// the demo runs every case, and its steps skip several.
func TestDemoSteps(t *testing.T) {
	steps := len(regexp.MustCompile(`(?m)^step "[0-9]+\. `).FindAllString(read(t, "../scripts/demo.sh"), -1))
	m := regexp.MustCompile("`scripts/demo.sh` runs (\\w+) steps").FindStringSubmatch(read(t, "../docs/wiki/Testing-and-Gates.md"))
	if m == nil || number(m[1]) != steps {
		t.Errorf("Testing-and-Gates doesn't say that scripts/demo.sh runs %d steps: %q", steps, m)
	}
}

// Testing-and-Gates counts the gate runs under gVisor KVM that results/sandbox.txt holds, and each of them passed.
// Before, it said single runs passed every time, from a count of three of which results/ holds one.
func TestKVMGateRuns(t *testing.T) {
	out := read(t, "../results/sandbox.txt")
	runs, said := strings.Count(out, "\n## runtime: runsc-kvm\n"), -1
	for _, m := range regexp.MustCompile(`(\w+) gate runs? under gVisor KVM`).FindAllStringSubmatch(read(t, "../docs/wiki/Testing-and-Gates.md"), -1) {
		if n := number(m[1]); n >= 0 { // not "the gate runs"
			said = n
		}
	}
	if said != runs || strings.Count(out, "\nPASS runsc-kvm\n") != runs {
		t.Errorf("Testing-and-Gates counts %d gate runs under gVisor KVM; results/sandbox.txt holds %d, and each must pass", said, runs)
	}
}

// Where the docs say what the audit chain doesn't catch, they name changes at the end of the log, and edits, deletions
// and insertions with every line after them rewritten: internal/audit's TestTamperDetected shows that Verify passes
// each. Before, the README said an edited or deleted line breaks the chain, and DECISIONS said so of an insertion too.
// Their only limit was removing the last lines or the oldest segments.
func TestAuditLimits(t *testing.T) {
	readme := read(t, "../README.md")
	for name, text := range map[string]string{
		"the README's Hiding an access row": between(readme, "\n| Hiding an access |", "\n"),
		"the README's limits":               between(readme, "\nLimits: ", "\n\n"),
		"the limit in DECISIONS 8":          between(between(read(t, "../DECISIONS.md"), "\n## 8. ", "\n## "), "Limit: ", "\n\n"),
		"STATUS":                            between(read(t, "../STATUS.md"), "Read on its own, ", "(`"),
		"Testing-and-Gates":                 between(read(t, "../docs/wiki/Testing-and-Gates.md"), "\n| Read on its own, ", "\n"),
	} {
		text = strings.Join(strings.Fields(text), " ") // a phrase may wrap onto the next line
		for _, want := range []string{"at the end", "insert", "every line after it"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s doesn't say %q: %q", name, want, text)
			}
		}
	}
}
