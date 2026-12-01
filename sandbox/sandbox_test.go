// The sandbox scripts need a VM and podman, which tests here can't have. These tests run the parts that are plain
// shell, with stand-ins for the tools, and read the files for the rest.
package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// find returns the first submatch of re in s, or fails with "no <what>".
func find(t *testing.T, what, re, s string) string {
	t.Helper()
	m := regexp.MustCompile(re).FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("no %s", what)
	}
	return m[1]
}

// stubs writes each script into a new dir, as an executable, and returns the dir.
func stubs(t *testing.T, scripts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func exitCode(t *testing.T, err error) int {
	t.Helper()
	var e *exec.ExitError
	if errors.As(err, &e) {
		return e.ExitCode()
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0
}

// A VM made from lima.yaml alone must have every tool the gate calls. Before, lima.yaml installed nothing.
func TestLimaInstallsTools(t *testing.T) {
	block := find(t, "system provision script in lima.yaml", `(?m)^provision:\n- mode: system\n  script: \|\n((?:    .*\n|\n)+)`, read(t, "lima.yaml"))
	script := regexp.MustCompile(`(?m)^    `).ReplaceAllString(block, "")
	if out, err := exec.Command("bash", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("provision script: %v\n%s", err, out)
	}
	pkgs := strings.Fields(find(t, "apt-get install in the provision script", `(?m)apt-get install -y (.+)$`, script))
	for _, p := range []string{"podman", "crun", "runc", "busybox-static", "runsc"} {
		if !slices.Contains(pkgs, p) {
			t.Errorf("the provision script doesn't install %s", p)
		}
	}
	// runsc comes from gVisor's apt repository, which apt checks against gVisor's key alone
	key := find(t, "gVisor repository with its key", `deb \[signed-by=(\S+)\] https://storage\.googleapis\.com/gvisor/releases release main`, script)
	if !strings.Contains(script, "curl -fsSL https://gvisor.dev/archive.key -o "+key+"\n") {
		t.Errorf("%s is not gVisor's key", key)
	}
}

// gate.sh first prints the guest's tool versions. Any missing tool must stop the gate there. Before, it printed
// "command not found" and went on.
func TestBannerStopsOnMissingTool(t *testing.T) {
	banner := find(t, "version banner in gate.sh", `limactl shell "\$VM" -- bash -c '([^']+)'`, read(t, "gate.sh"))
	tools := []string{"podman", "crun", "runc", "runsc"}
	scripts := map[string]string{}
	for _, name := range tools {
		// more than a pipe holds, so a reader that stops at the first line would kill the tool with SIGPIPE
		scripts[name] = "echo " + name + " version 1\necho " + strings.Repeat("x", 1<<18)
	}
	bin := stubs(t, scripts)
	for _, name := range []string{"uname", "ls", "sed", "head"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	run := func() error {
		cmd := exec.Command("bash", "-c", banner)
		cmd.Env = append(os.Environ(), "PATH="+bin)
		return cmd.Run()
	}
	if err := run(); err != nil {
		t.Fatalf("with every tool there: %v", err)
	}
	for _, name := range tools {
		p := filepath.Join(bin, name)
		if err := os.Rename(p, p+".off"); err != nil {
			t.Fatal(err)
		}
		if err := run(); err == nil {
			t.Errorf("the banner goes on without %s", name)
		}
		if err := os.Rename(p+".off", p); err != nil {
			t.Fatal(err)
		}
	}
}

// The check that runs in each container, run here with stand-ins for the agent, nc, ip and sleep. The first two cases
// must pass. Each other case changes what one control in run.sh changes, or makes ip fail, and the check must fail
// with that check's code.
func TestCheck(t *testing.T) {
	check := find(t, "check in run.sh", `(?s)cat >"\$ROOTFS/bin/check" <<'EOF'\n(.*?)\nEOF\n`, read(t, "run.sh"))
	bin := stubs(t, map[string]string{
		// the host revokes the task while the check sleeps; then its socket is gone
		"agentbox-identity": `if [ -e "$STUB_DIR/revoked" ]; then
  echo 'agentbox-identity: Get "http://broker/svc/notes/notes": dial unix /run/identity/identity.sock: connect: no such file or directory' >&2
  exit 1
fi
echo '200 {"notes":[]}'`,
		"sleep": `[ "$STUB_REVOKE" != yes ] || : >"$STUB_DIR/revoked"`,
		"nc":    `[ "$STUB_CONNECTS" = yes ]`,
		"ip":    `[ "$STUB_LINKS" != fail ] && printf '%s' "$STUB_LINKS"`,
	})
	lo := `1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00` + "\n"
	eth := `2: eth0@if7: <BROADCAST,MULTICAST,UP,LOWER_UP,M-DOWN> mtu 1500 qdisc noqueue qlen 1000\    link/ether 4e:8c:1a:0b:2d:3f brd ff:ff:ff:ff:ff:ff` + "\n"
	for _, c := range []struct {
		name, links, connects, revoke string
		want                          int
	}{
		{"only loopback", lo, "no", "yes", 0},
		{"no link at all, as under gVisor", "", "no", "yes", 0},
		{"host network: the probe reaches the service", lo + eth, "yes", "yes", 12},
		{"bridge network: a link besides loopback", lo + eth, "no", "yes", 14},
		{"ip fails", "fail", "no", "yes", 14},
		{"no revoke: still served", lo, "no", "no", 13},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			// the check writes to its container's /tmp; here that is dir
			cmd := exec.Command("sh", "-c", strings.ReplaceAll(check, "/tmp/", dir+"/"))
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "STUB_DIR="+dir,
				"STUB_LINKS="+c.links, "STUB_CONNECTS="+c.connects, "STUB_REVOKE="+c.revoke)
			out, err := cmd.CombinedOutput()
			if got := exitCode(t, err); got != c.want {
				t.Errorf("exit %d, want %d\n%s", got, c.want, out)
			}
		})
	}
}

// DECISIONS 13: every negative check has a control that must fail it, with that check's exit code. Check 1 is the
// positive one: the agent must reach the service.
func TestEveryCheckHasAControl(t *testing.T) {
	run := read(t, "run.sh")
	check := find(t, "check in run.sh", `(?s)<<'EOF'\n(.*?)\nEOF\n`, run)
	codes := map[string]bool{}
	for _, m := range regexp.MustCompile(`exit (\d+)`).FindAllStringSubmatch(check, -1) {
		codes[m[1]] = m[1] != "0" && m[1] != "11"
	}
	controls := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^control (\d+) `).FindAllStringSubmatch(run, -1) {
		controls[m[1]] = true
	}
	for code, negative := range codes {
		if negative && !controls[code] {
			t.Errorf("no control must fail with exit %s", code)
		}
	}
	for code := range controls {
		if !codes[code] {
			t.Errorf("a control wants exit %s, which no negative check gives", code)
		}
	}
}

// Both scripts pick podman's flags by the runtime's name. A name they don't know, such as a typo, must stop them.
// Before, startup.sh timed the previous runtime again, or podman's default, and printed it under that name.
func TestUnknownRuntimeRefused(t *testing.T) {
	known := []string{"crun", "runc", "runsc-systrap", "runsc-kvm"}
	for _, f := range []string{"run.sh", "startup.sh"} {
		t.Run(f, func(t *testing.T) {
			pick := find(t, "runtime case in "+f, `(?ms)^(\s*case \$rt in$.*?^\s*esac)$`, read(t, f))
			script := "for rt in " + strings.Join(known, " ") + " runsc-sytrap; do\nargs=()\n" + pick + "\necho \"$rt: ${args[*]}\"\ndone"
			out, err := exec.Command("bash", "-c", script).CombinedOutput()
			if code := exitCode(t, err); code != 2 || !strings.Contains(string(out), "unknown runtime runsc-sytrap") {
				t.Errorf("exit %d, want 2 and a refusal\n%s", code, out)
			}
			for _, rt := range known {
				if !strings.Contains(string(out), rt+": --runtime ") {
					t.Errorf("no flags for %s\n%s", rt, out)
				}
			}
		})
	}
}

// DECISIONS 12: containers and temp dirs have the agent-identity prefix, so they are easy to tell apart from
// agentbox's own.
func TestAgentIdentityPrefix(t *testing.T) {
	name, mktemp := regexp.MustCompile(`--name "?agent-identity-`), regexp.MustCompile(`mktemp[^)\n]*`)
	for _, f := range []string{"run.sh", "startup.sh", "../scripts/demo.sh", "../README.md"} {
		for _, l := range strings.Split(strings.ReplaceAll(read(t, f), "\\\n", " "), "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			if strings.Contains(l, "podman run") && !name.MatchString(l) {
				t.Errorf("%s: a container without the prefix: %s", f, l)
			}
			for _, m := range mktemp.FindAllString(l, -1) {
				if !strings.Contains(m, " /tmp/agent-identity-") {
					t.Errorf("%s: a temp dir without the prefix: %s", f, m)
				}
			}
		}
	}
}
