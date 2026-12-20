package claimuri

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

const (
	tok  = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde" // 43 base64url
	pin  = "7794705abd7cba3d5e8544467af7b09ae816edb49547a40ef8f5bd23a9efbb57"
	link = "https://192.168.210.188:7660/claim/" + tok
)

// worstHost is the longest host name CheckHost accepts (253 characters).
var worstHost = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)

func TestFixtures(t *testing.T) {
	if len(tok) != TokenLen || len(pin) != SPKILen {
		t.Fatal("test fixtures have the wrong length")
	}
}

func mustBuild(tb testing.TB, l string) string {
	tb.Helper()
	s, err := Build(l, pin)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

func TestRoundTrip(t *testing.T) {
	for _, l := range []string{
		link,
		"https://lazywolf.lan/claim/" + tok,
		"https://lazywolf.lan:443/claim/" + tok,
		"https://HomePC.LAN:1/claim/" + tok,
		"https://127.0.0.1:7660/claim/" + tok,
		"https://localhost:7660/claim/" + tok,
		"https://" + worstHost + ":65535/claim/" + tok,
	} {
		s := mustBuild(t, l)
		if !strings.HasPrefix(s, "lazywolf://claim?v=1&u=https%3A%2F%2F") || !strings.HasSuffix(s, "&spki="+pin) {
			t.Fatalf("Build form: %s", s)
		}
		c, err := Parse(s)
		if err != nil {
			t.Fatalf("Parse(Build(%q)): %v", l, err)
		}
		if c.URL != l || c.SPKI != pin {
			t.Fatalf("round trip: %+v, want %s %s", c, l, pin)
		}
	}
	c, _ := Parse(mustBuild(t, link))
	if c.Host() != "192.168.210.188:7660" {
		t.Fatalf("Host() = %q", c.Host())
	}
}

func TestExactForm(t *testing.T) {
	want := "lazywolf://claim?v=1&u=" + url.QueryEscape(link) + "&spki=" + pin
	if got := mustBuild(t, link); got != want {
		t.Fatalf("Build = %s, want %s", got, want)
	}
	// Parameter order is free; any valid query escaping of u is read.
	for _, s := range []string{
		"lazywolf://claim?spki=" + pin + "&u=" + url.QueryEscape(link) + "&v=1",
		"lazywolf://claim?u=" + url.QueryEscape(link) + "&v=1&spki=" + pin,
		"lazywolf://claim?v=1&u=" + link + "&spki=" + pin, // unescaped (a link holds no & = #)
		"lazywolf://claim?v=1&u=https%3a%2f%2f192.168.210.188%3a7660%2fclaim%2f" + tok + "&spki=" + pin,
		// The prefix only ignores ASCII case (QR alphanumeric mode).
		"LAZYWOLF://CLAIM?v=1&u=" + url.QueryEscape(link) + "&spki=" + pin,
		"LazyWolf://Claim?v=1&u=" + url.QueryEscape(link) + "&spki=" + pin,
	} {
		c, err := Parse(s)
		if err != nil || c.URL != link || c.SPKI != pin {
			t.Fatalf("Parse(%s) = %+v, %v", s, c, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	q := url.QueryEscape
	good := "v=1&u=" + q(link) + "&spki=" + pin
	withU := func(u string) string { return "lazywolf://claim?v=1&u=" + q(u) + "&spki=" + pin }
	cases := map[string]string{
		"empty":               "",
		"no query":            "lazywolf://claim",
		"empty query":         "lazywolf://claim?",
		"scheme unicode fold": "lazywolf://\u212alaim?" + good,
		"prefix non-ascii":    "lazywolf://cla\u0130m?" + good,
		"other scheme":        "lazywolfx://claim?" + good,
		"https scheme":        "https://claim?" + good,
		"upper keys":          "LAZYWOLF://CLAIM?V=1&U=" + q(link) + "&SPKI=" + pin,
		"upper spki key":      "LAZYWOLF://CLAIM?v=1&u=" + q(link) + "&SPKI=" + pin,
		"upper query":         strings.ToUpper("lazywolf://claim?" + good),
		"upper prefix spki":   "LAZYWOLF://CLAIM?v=1&u=" + q(link) + "&spki=" + strings.ToUpper(pin),
		"other host":          "lazywolf://claims?" + good,
		"path":                "lazywolf://claim/?" + good,
		"opaque":              "lazywolf:claim?" + good,
		"userinfo":            "lazywolf://x@claim?" + good,
		"port":                "lazywolf://claim:1?" + good,
		"leading space":       " lazywolf://claim?" + good,
		"fragment":            "lazywolf://claim?" + good + "#x",
		"fragment in u":       "lazywolf://claim?v=1&u=" + q(link) + "#&spki=" + pin,
		"semicolon":           "lazywolf://claim?v=1;u=" + q(link) + "&spki=" + pin,
		"trailing space":      "lazywolf://claim?" + good + " ",
		"newline":             "lazywolf://claim?" + good + "\n",
		"v=2":                 "lazywolf://claim?v=2&u=" + q(link) + "&spki=" + pin,
		"v=0":                 "lazywolf://claim?v=0&u=" + q(link) + "&spki=" + pin,
		"v=01":                "lazywolf://claim?v=01&u=" + q(link) + "&spki=" + pin,
		"v=1.0":               "lazywolf://claim?v=1.0&u=" + q(link) + "&spki=" + pin,
		"v escaped":           "lazywolf://claim?v=%31&u=" + q(link) + "&spki=" + pin,
		"no v":                "lazywolf://claim?u=" + q(link) + "&spki=" + pin,
		"no u":                "lazywolf://claim?v=1&spki=" + pin,
		"no spki":             "lazywolf://claim?v=1&u=" + q(link),
		"empty v":             "lazywolf://claim?v=&u=" + q(link) + "&spki=" + pin,
		"empty u":             "lazywolf://claim?v=1&u=&spki=" + pin,
		"bare key":            "lazywolf://claim?v&u=" + q(link) + "&spki=" + pin,
		"repeated v":          "lazywolf://claim?v=1&" + good,
		"repeated u":          "lazywolf://claim?" + good + "&u=" + q(link),
		"repeated spki":       "lazywolf://claim?" + good + "&spki=" + pin,
		"extra param":         "lazywolf://claim?" + good + "&x=1",
		"empty key":           "lazywolf://claim?" + good + "&=1",
		"key case":            "lazywolf://claim?V=1&u=" + q(link) + "&spki=" + pin,
		"escaped key":         "lazywolf://claim?%76=1&u=" + q(link) + "&spki=" + pin,
		"trailing &":          "lazywolf://claim?" + good + "&",
		"double &":            "lazywolf://claim?v=1&&u=" + q(link) + "&spki=" + pin,
		"spki upper":          "lazywolf://claim?v=1&u=" + q(link) + "&spki=" + strings.ToUpper(pin),
		"spki short":          "lazywolf://claim?v=1&u=" + q(link) + "&spki=" + pin[:63],
		"spki long":           "lazywolf://claim?v=1&u=" + q(link) + "&spki=" + pin + "0",
		"spki non-hex":        "lazywolf://claim?v=1&u=" + q(link) + "&spki=" + pin[:63] + "g",
		"spki zero":           "lazywolf://claim?v=1&u=" + q(link) + "&spki=" + strings.Repeat("0", 64),
		"spki escaped":        "lazywolf://claim?v=1&u=" + q(link) + "&spki=%65" + pin[1:],
		"spki base64":         "lazywolf://claim?v=1&u=" + q(link) + "&spki=7cB45+ikj/0OVC3WsRNYGQpBQ6+ZNrfkxP+cb7OHzPs=",
		"bad escape":          "lazywolf://claim?v=1&u=https%3A%2F%2Fh%2Fclaim%2F%zz&spki=" + pin,
		"u http":              withU("http://192.168.210.188:7660/claim/" + tok),
		"u HTTPS case":        withU("HTTPS://192.168.210.188:7660/claim/" + tok),
		"u other scheme":      withU("lazywolf://claim/" + tok),
		"u relative":          withU("/claim/" + tok),
		"u scheme-relative":   withU("//h/claim/" + tok),
		"u no host":           withU("https:///claim/" + tok),
		"u port only":         withU("https://:7660/claim/" + tok),
		"u empty port":        withU("https://h:/claim/" + tok),
		"u port 0":            withU("https://h:0/claim/" + tok),
		"u port leading 0":    withU("https://h:07660/claim/" + tok),
		"u port too big":      withU("https://h:65536/claim/" + tok),
		"u port name":         withU("https://h:https/claim/" + tok),
		"u userinfo":          withU("https://me@h/claim/" + tok),
		"u user:pass":         withU("https://me:pw@h/claim/" + tok),
		"u query":             withU(link + "?x=1"),
		"u empty query":       withU(link + "?"),
		"u fragment":          withU(link + "#x"),
		"u trailing slash":    withU(link + "/"),
		"u short token":       withU(link[:len(link)-1]),
		"u long token":        withU(link + "A"),
		"u token padding":     withU(link[:len(link)-1] + "="),
		"u token std base64":  withU(link[:len(link)-1] + "+"),
		"u token dot":         withU(link[:len(link)-1] + "."),
		"u escaped token":     withU("https://h/claim/%41" + tok[1:]),
		"u escaped slash":     withU("https://h/claim%2F" + tok),
		"u other route":       withU("https://h/api/claim/" + tok),
		"u route case":        withU("https://h/Claim/" + tok),
		"u dot segment":       withU("https://h/x/../claim/" + tok),
		"u double slash":      withU("https://h//claim/" + tok),
		"u no path":           withU("https://h"),
		"u route only":        withU("https://h/claim/"),
		"u backslash":         withU("https://h\\claim/" + tok),
		"u space":             withU("https://h /claim/" + tok),
		"u plus as space":     "lazywolf://claim?v=1&u=https://h+/claim/" + tok + "&spki=" + pin,
		"u control":           withU("https://h/claim/" + tok + "\x00"),
		"u tab":               withU("https://h\t/claim/" + tok),
		"u leading space":     withU(" " + link),
		"u nested claim uri":  withU(Prefix + good),
		"u bad ipv6":          withU("https://[fd00::1/claim/" + tok),
		"u ipv6":              withU("https://[fd00::1]:7660/claim/" + tok),
		"u ipv6 loopback":     withU("https://[::1]:7660/claim/" + tok),
		"u ipv6 zone":         withU("https://[fe80::1%25eth0]:7660/claim/" + tok),
		"u ipv4 in brackets":  withU("https://[192.168.1.5]:7660/claim/" + tok),
		"u ipv4-mapped":       withU("https://[::ffff:192.168.1.5]:7660/claim/" + tok),
		"u non-ascii host":    withU("https://wölf.lan/claim/" + tok),
		"u escaped non-ascii": withU("https://w%C3%B6lf.lan/claim/" + tok),
		"u escaped host":      withU("https://wolf%2Elan/claim/" + tok),
		"u idn host":          withU("https://xn--wlf-sna.lan/claim/" + tok),
		"u idn label case":    withU("https://wolf.XN--p1ai/claim/" + tok),
		"u underscore host":   withU("https://wolf_pc.lan/claim/" + tok),
		"u leading hyphen":    withU("https://-wolf.lan/claim/" + tok),
		"u trailing hyphen":   withU("https://wolf-.lan/claim/" + tok),
		"u empty label":       withU("https://wolf..lan/claim/" + tok),
		"u trailing dot":      withU("https://wolf.lan./claim/" + tok),
		"u leading dot":       withU("https://.wolf.lan/claim/" + tok),
		"u label 64":          withU("https://" + strings.Repeat("a", 64) + ".lan/claim/" + tok),
		"u host 254":          withU("https://a" + worstHost + "/claim/" + tok),
		"u short ipv4":        withU("https://192.168.1/claim/" + tok),
		"u big ipv4":          withU("https://192.168.1.256/claim/" + tok),
		"u ipv4 leading 0":    withU("https://192.168.01.5/claim/" + tok),
		"u five parts":        withU("https://1.2.3.4.5/claim/" + tok),
		"u numeric name":      withU("https://3232235781/claim/" + tok),
		"u hex ipv4":          withU("https://0x7f.1/claim/" + tok),
		"u hex last label":    withU("https://wolf.0xAB/claim/" + tok),
		"u star host":         withU("https://*.lan/claim/" + tok),
		"too long":            "lazywolf://claim?" + good + strings.Repeat("&", MaxLen),
		"too long (big host)": withU("https://" + strings.Repeat("a", MaxLen) + "/claim/" + tok),
	}
	for name, s := range cases {
		c, err := Parse(s)
		if err == nil {
			t.Errorf("%s: accepted %q as %+v", name, s, c)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error %v does not wrap ErrInvalid", name, err)
		}
		if strings.Contains(err.Error(), tok[:20]) {
			t.Errorf("%s: error repeats the token: %v", name, err)
		}
	}
}

func TestBuildRejects(t *testing.T) {
	for name, c := range map[string][2]string{
		"http":        {"http://h/claim/" + tok, pin},
		"query":       {link + "?x", pin},
		"short token": {link[:len(link)-1], pin},
		"userinfo":    {"https://u@h/claim/" + tok, pin},
		"no host":     {"https:///claim/" + tok, pin},
		"empty url":   {"", pin},
		"spki upper":  {link, strings.ToUpper(pin)},
		"spki short":  {link, pin[:10]},
		"spki zero":   {link, strings.Repeat("0", 64)},
		"spki empty":  {link, ""},
		"huge host":   {"https://" + strings.Repeat("a", MaxLen) + "/claim/" + tok, pin},
		"host 254":    {"https://a" + worstHost + "/claim/" + tok, pin},
		"ipv6":        {"https://[fd00::1]:7660/claim/" + tok, pin},
		"ipv6 zone":   {"https://[fe80::1%25eth0]:7660/claim/" + tok, pin},
		"non-ascii":   {"https://wölf.lan/claim/" + tok, pin},
		"idn":         {"https://xn--wlf-sna.lan/claim/" + tok, pin},
	} {
		s, err := Build(c[0], c[1])
		switch {
		case err == nil || !errors.Is(err, ErrInvalid):
			t.Errorf("%s: Build = %q, %v", name, s, err)
		case strings.Contains(err.Error(), tok[:20]):
			t.Errorf("%s: error repeats the token", name)
		}
	}
}

// TestWorstCaseFits: the longest URI Build can make (253-character host,
// port 65535) is WorstLen bytes, well under MaxLen, and parses back.
func TestWorstCaseFits(t *testing.T) {
	if WorstLen != 422 || WorstLen > MaxLen || MaxLen != 512 {
		t.Fatalf("WorstLen %d, MaxLen %d", WorstLen, MaxLen)
	}
	l := "https://" + worstHost + ":65535/claim/" + tok
	s := mustBuild(t, l)
	if len(s) != WorstLen {
		t.Fatalf("worst case is %d bytes, want %d", len(s), WorstLen)
	}
	if c, err := Parse(s); err != nil || c.URL != l {
		t.Fatalf("worst case: %+v %v", c, err)
	}
	if typical := mustBuild(t, link); len(typical) > 200 {
		t.Fatalf("typical URI is %d bytes", len(typical))
	}
}

// TestMaxLenBoundary: Build never gets near MaxLen, but Parse also reads
// other valid escapings of u (a letter as %61 adds two bytes). Exactly
// MaxLen bytes parse; longer is refused by the length check alone.
func TestMaxLenBoundary(t *testing.T) {
	l := "https://" + worstHost + ":65535/claim/" + tok
	s := mustBuild(t, l)
	pad := func(n int) string { // escape n of the host's a's
		return strings.Replace(s, "https%3A%2F%2F"+strings.Repeat("a", n), "https%3A%2F%2F"+strings.Repeat("%61", n), 1)
	}
	exact := pad((MaxLen - WorstLen) / 2)
	if len(exact) != MaxLen {
		t.Fatalf("len %d, want %d", len(exact), MaxLen)
	}
	if c, err := Parse(exact); err != nil || c.URL != l {
		t.Fatalf("MaxLen URI: %+v %v", c, err)
	}
	over := pad((MaxLen-WorstLen)/2 + 1)
	if len(over) != MaxLen+2 {
		t.Fatalf("len %d", len(over))
	}
	_, err := Parse(over)
	if err == nil || !strings.Contains(err.Error(), "longer than 512 bytes") {
		t.Fatalf("MaxLen+2: %v", err)
	}
	if _, err := Parse(exact + "&"); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("MaxLen+1: %v", err)
	}
}

func TestCheckHost(t *testing.T) {
	for _, h := range []string{"192.168.210.188", "10.0.0.1", "127.0.0.1", "0.0.0.0", "localhost", "wolf", "HomePC", "homepc.lan", "a.b.c.d.e", "1wolf.lan", "wolf.l4n", "wolf.lan1", worstHost} {
		if err := CheckHost(h); err != nil {
			t.Errorf("CheckHost(%q): %v", h, err)
		}
	}
	for _, h := range []string{"", "::1", "fd00::1", "fe80::1%eth0", "::ffff:192.168.1.5", "[::1]", "wölf", "ｗolf.lan", "xn--wlf-sna", "XN--p1ai",
		"wolf_pc", "-wolf", "wolf-", "wolf..lan", "wolf.lan.", ".wolf", strings.Repeat("a", 64), "a" + worstHost,
		"1.2.3", "1.2.3.4.5", "192.168.1.256", "192.168.01.5", "3232235781", "0x7f.1", "0x", "wolf.0xab", "wolf.123", "wolf lan", "wolf%2elan", "*.lan"} {
		err := CheckHost(h)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("CheckHost(%q) = %v", h, err)
		}
	}
	for _, h := range []string{"[192.168.1.5]:7660", "[wolf.lan]", "wolf%2elan", "192.168.1.5%25eth0"} {
		if CheckURLHost(&url.URL{Scheme: "https", Host: h}) == nil {
			t.Errorf("CheckURLHost(%q) accepted", h)
		}
	}
	if err := CheckURLHost(&url.URL{Scheme: "https", Host: "192.168.1.5:7660"}); err != nil {
		t.Error(err)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for h, want := range map[string]bool{
		"127.0.0.1": true, "127.3.2.1": true, "::1": true, "::1%lo": true, "::ffff:127.0.0.1": true, "localhost": true, "LocalHost": true,
		"192.168.1.5": false, "0.0.0.0": false, "::": false, "fd00::1": false, "wolf.lan": false, "localhost.lan": false, "": false, "[::1]": false,
	} {
		if IsLoopbackHost(h) != want {
			t.Errorf("IsLoopbackHost(%q) != %v", h, want)
		}
	}
}
func FuzzParse(f *testing.F) {
	f.Add(mustBuild(f, link))
	f.Add(strings.Replace(mustBuild(f, link), Prefix, strings.ToUpper(Prefix), 1))
	f.Add("lazywolf://claim?v=1&u=x&spki=" + pin)
	f.Add(mustBuild(f, "https://"+worstHost+":65535/claim/"+tok))
	f.Add("lazywolf://claim?v=1&u=" + url.QueryEscape("https://[fd00::1]:7660/claim/"+tok) + "&spki=" + pin)
	f.Fuzz(func(t *testing.T, s string) {
		c, err := Parse(s)
		if err != nil {
			return
		}
		if len(s) > MaxLen {
			t.Fatalf("parsed %d bytes", len(s))
		}
		// Only the prefix's ASCII case is free: the lower-case prefix with
		// the same query parses the same.
		if c2, err := Parse(Prefix + s[len(Prefix):]); err != nil || c2 != c {
			t.Fatalf("prefix case changes the result: %+v %v", c2, err)
		}
		if !strings.EqualFold(s[:len(Prefix)], Prefix) {
			t.Fatalf("parsed with prefix %q", s[:len(Prefix)])
		}
		// Whatever parses builds back to a URI that parses the same.
		b, err := Build(c.URL, c.SPKI)
		if err != nil {
			t.Fatalf("parsed but does not build: %v", err)
		}
		if c2, err := Parse(b); err != nil || c2 != c {
			t.Fatalf("rebuild differs: %+v %v", c2, err)
		}
		// Every parsed host passes the shared host rule; the canonical
		// form is never longer than the worst case.
		if u, err := url.Parse(c.URL); err != nil || CheckURLHost(u) != nil || len(b) > WorstLen {
			t.Fatalf("host rule or length: %d %v", len(b), err)
		}
	})
}
