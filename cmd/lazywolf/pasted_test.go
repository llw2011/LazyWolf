package main

import (
	"bytes"
	"strings"
	"testing"

	"lazywolf/internal/claimuri"
	"lazywolf/internal/firewall"
)

// pastedInputs are a full claim link and full claim codes (as printed,
// and with the upper-case prefix some QR apps give), all with tok.
func pastedInputs(t *testing.T) (tok string, in []string) {
	t.Helper()
	tok = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde"
	link := "https://192.168.210.188:7660/claim/" + tok
	code, err := claimuri.Build(link, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	return tok, []string{link, code, "LAZYWOLF:" + code[len("lazywolf:"):]}
}

// leaks reports whether text repeats the token, the input or its host.
func leaks(text, tok, in string) bool {
	return strings.Contains(text, tok) || strings.Contains(text, tok[:12]) || strings.Contains(text, in) ||
		strings.Contains(text, "192.168.210.188") || strings.Contains(text, "%2Fclaim%2F")
}

const pastedMsg = "claim link or claim code"

// A claim link or code pasted in any position of the client CLI is
// refused without being repeated.
func TestClientPastedClaimNotEchoed(t *testing.T) {
	tok, inputs := pastedInputs(t)
	data := t.TempDir()
	for _, p := range inputs {
		for _, args := range [][]string{
			{p},                    // unknown command
			{p, "-name", "home"},   // unknown command with flags
			{"endpoint", p},        // unknown endpoint verb
			{"forward", p},         // unknown forward verb
			{"status", "-name", p}, // profile name
			{"remove", "-name", p}, // profile name
			{"run", "-name", p},    // profile name
			{"status", "-data", p}, // data dir
			{"import", p},          // .conf file
			{"endpoint", "add", p}, // endpoint
			{"endpoint", "rm", p},  // endpoint
			{"forward", "add", p},  // forward spec
			{"forward", "rm", p},   // forward
			{"run", "-L", p},       // forward flag (flag.Value)
			{"run", "-dns", p},     // resolver
			{"status", "-x=" + p},  // undefined flag
			{"claim", "-name", p, "https://127.0.0.1:9/claim/" + strings.Repeat("Q", 43), "-tls-spki-sha256", strings.Repeat("ab", 32)}, // profile name with claim
		} {
			var out, errb bytes.Buffer
			code := runClient(append(args, "-data", data), &out, &errb)
			text := out.String() + errb.String()
			if code == 0 || leaks(text, tok, p) {
				t.Errorf("%.30q: exit %d, output repeats the input:\n%s", args, code, text)
			}
			// Without a profile some commands stop at "not found" first:
			// that message repeats nothing either.
			if !strings.Contains(text, pastedMsg) && !strings.Contains(text, "not found") {
				t.Errorf("%.30q: no claim message:\n%s", args, text)
			}
		}
	}
	// Ordinary typos are still repeated.
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"bogus"}, `client: unknown command "bogus"`},
		{[]string{"endpoint", "bogus"}, `client: unknown command "endpoint bogus"`},
		{[]string{"run", "-L", "bogus"}, `forward "bogus": missing =`},
	} {
		var out, errb bytes.Buffer
		if code := runClient(append(c.args, "-data", data), &out, &errb); code != 2 || !strings.Contains(errb.String(), c.want) {
			t.Errorf("%q: exit %d, err %q", c.args, code, errb.String())
		}
	}
}

// The same for the console CLI: nothing reaches the server either.
func TestConsolePastedClaimNotEchoed(t *testing.T) {
	c := newConsoleTS(t)
	tok, inputs := pastedInputs(t)
	read := func(string) ([]byte, bool, error) { t.Fatal("read a password"); return nil, false, nil }
	qr := t.TempDir() + `\new.png`
	for _, p := range inputs {
		for _, args := range [][]string{
			{p},                    // unknown command
			{"device", p},          // unknown device verb
			{"claim", p},           // unknown claim verb
			{"devices", "-url", p}, // console address
			{"devices", "-url", c.ts.URL, "-tls-spki-sha256", p}, // pin
			{"devices", "-data", p},                              // data dir (no pin)
			{"devices", "-x=" + p},                               // undefined flag
			{"device", "revoke", p},                              // device id
			{"device", "delete", p},                              // device id
			{"claim", "new", "-name", p},                         // device name
			{"claim", "new", "-device", p},
			{"claim", "new", "-name", "lab", "-grant", p},
			{"claim", "new", "-name", "lab", "-grant", "webui," + p},
			{"claim", "new", "-name", "lab", "-qr", p},
			{"claim", "new", "-name", "lab", "-qr", qr, "-qr-host", p},
		} {
			var out, errb bytes.Buffer
			// -url and -data positions run as given (-data matters only
			// without a pin); the others get the test console's.
			full := args
			if len(args) < 2 || args[1] != "-url" && args[1] != "-data" {
				full = append(append([]string{}, args...), "-url", c.ts.URL, "-tls-spki-sha256", c.pin.String())
			}
			code := runConsole(full, read, &out, &errb)
			if text := out.String() + errb.String(); code != 2 || leaks(text, tok, p) || !strings.Contains(text, pastedMsg) {
				t.Errorf("%.30q: exit %d, output:\n%s", args, code, text)
			}
		}
	}
	if c.reqs.Load() != 0 {
		t.Fatalf("pasted input reached the server: %d requests", c.reqs.Load())
	}
	// Ordinary typos are still repeated (-url checks only for a claim
	// path or code: https:// itself is expected there).
	for _, x := range []struct {
		args []string
		want string
	}{
		{[]string{"bogus"}, `unknown command "bogus"`},
		{[]string{"devices", "-url", "ftp://127.0.0.1:7660"}, `-url "ftp://127.0.0.1:7660": want https://host:port`},
		{[]string{"devices", "-url", "https://127.0.0.1:7660/api"}, `-url "https://127.0.0.1:7660/api"`},
	} {
		var out, errb bytes.Buffer
		if code := runConsole(x.args, read, &out, &errb); code != 2 || !strings.Contains(errb.String(), x.want) {
			t.Errorf("%q: exit %d, err %q", x.args, code, errb.String())
		}
	}
}

// run, doctor, passwd, firewall and tls take no link or code at all.
func TestServerSidePastedClaimNotEchoed(t *testing.T) {
	tok, inputs := pastedInputs(t)
	for _, p := range inputs {
		var b bytes.Buffer
		if !pastedArg("lazywolf run", []string{"-console", p}, &b) || leaks(b.String(), tok, p) || !strings.Contains(b.String(), pastedMsg) {
			t.Errorf("pastedArg: %q", b.String())
		}
		errs := []error{checkConsoleAddr(p, false), checkConsoleAddr(p, true)}
		_, err := parseWGListen(p)
		errs = append(errs, err)
		_, err = parseDNS(p)
		errs = append(errs, err)
		_, err = consoleRulePort(p, true)
		errs = append(errs, err)
		_, err = firewall.ParseRemote(p, true, false)
		errs = append(errs, err)
		_, err = firewall.ParseRemote("LocalSubnet,"+p, true, false)
		errs = append(errs, err)
		for i, err := range errs {
			if err == nil || leaks(err.Error(), tok, p) || !strings.Contains(err.Error(), pastedMsg) {
				t.Errorf("check %d: %v", i, err)
			}
		}
	}
	var b bytes.Buffer
	if pastedArg("lazywolf run", []string{"-console", "127.0.0.1:7660", "-dns", "223.5.5.5"}, &b) || b.Len() != 0 {
		t.Errorf("ordinary arguments refused: %q", b.String())
	}
	// Ordinary typos are still repeated.
	if _, err := parseDNS("1.2.3"); err == nil || !strings.Contains(err.Error(), `"1.2.3" is not ip`) {
		t.Errorf("parseDNS typo: %v", err)
	}
	if err := checkConsoleAddr("0.0.0.0:7660", false); err == nil || !strings.Contains(err.Error(), `-console "0.0.0.0:7660" is not loopback`) {
		t.Errorf("checkConsoleAddr typo: %v", err)
	}
	if _, err := firewall.ParseRemote("10.0.0.1", true, false); err == nil || !strings.Contains(err.Error(), `-remote "10.0.0.1"`) {
		t.Errorf("ParseRemote typo: %v", err)
	}
}
