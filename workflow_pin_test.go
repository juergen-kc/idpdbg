package main

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// TestKeycloakPinDigestCheck runs the digest check from the keycloak-pin
// workflow in bash. The check must accept one bare digest and nothing else:
// the value goes into GITHUB_OUTPUT and from there into a sed program, so a
// value with an extra line must not pass because one of its lines is valid.
func TestKeycloakPinDigestCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("needs bash")
	}
	wf, err := os.ReadFile(".github/workflows/keycloak-pin.yml")
	if err != nil {
		t.Fatal(err)
	}
	var check string
	for _, l := range strings.Split(string(wf), "\n") {
		if strings.Contains(l, "not a sha256 digest") {
			check = strings.TrimSpace(l)
		}
	}
	if check == "" {
		t.Fatal("digest check not found in keycloak-pin.yml")
	}
	digest := "sha256:" + strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name string
		d    string
		ok   bool
	}{
		{"digest", digest, true},
		{"empty", "", false},
		{"short", digest[:len(digest)-1], false},
		{"upper case", strings.ToUpper(digest), false},
		{"trailing newline", digest + "\n", false},
		{"line before", "x}\n" + digest, false},
		{"heredoc around it", "PAYLOAD\nk<<D\n" + digest + "\nD", false},
		{"second key", digest + "\nold=s/x/y/", false},
	} {
		cmd := exec.Command(bash, "-c", "d=$1\n"+check, "check", tc.d)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if (err == nil) != tc.ok {
			t.Errorf("%s: accepted=%v, want %v (%s)", tc.name, err == nil, tc.ok, out)
		}
	}
}
