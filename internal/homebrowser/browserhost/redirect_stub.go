package browserhost

import (
	"bytes"
	"io"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

// Some LAN devices respond with an empty shell instead of a Location header.
// Match the whole shell, never search a page for a promising URL or execute JS.
// The caller still applies the same origin, hop, and deadline checks.
func redirectStub(body []byte) string {
	if len(body) > 16<<10 {
		return ""
	}
	z := html.NewTokenizer(bytes.NewReader(body))
	var script, onload, refresh string
	seen := map[string]bool{}
	var stack []string
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			if z.Err() != io.EOF || len(stack) != 0 || len(z.Raw()) != 0 {
				return ""
			}
			break
		}
		if kind == html.TextToken {
			if len(bytes.TrimSpace(z.Raw())) != 0 {
				return ""
			}
			continue
		}
		token := z.Token()
		tag := token.Data
		if kind == html.DoctypeToken && stubDoctype.MatchString(tag) && len(seen) == 0 {
			seen["!doctype"] = true
			continue
		}
		if kind == html.EndTagToken {
			if len(stack) == 0 || stack[len(stack)-1] != tag || len(token.Attr) != 0 {
				return ""
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if kind != html.StartTagToken && !(kind == html.SelfClosingTagToken && tag == "meta") {
			return ""
		}
		if seen[tag] && tag != "meta" {
			return ""
		}
		seen[tag] = true
		attrs := map[string]string{}
		for _, attr := range token.Attr {
			if _, duplicate := attrs[attr.Key]; duplicate || attr.Val == "" {
				return ""
			}
			attrs[attr.Key] = attr.Val
		}
		switch tag {
		case "html":
			if len(attrs) > 0 && (len(attrs) != 1 || attrs["xmlns"] != "http://www.w3.org/1999/xhtml") {
				return ""
			}
		case "head", "title":
			if len(attrs) != 0 {
				return ""
			}
		case "body":
			onload = attrs["onload"]
			if len(attrs) > 0 && (len(attrs) != 1 || onload == "") {
				return ""
			}
		case "meta":
			if len(attrs) == 1 && strings.EqualFold(attrs["charset"], "utf-8") {
				continue
			}
			if len(attrs) != 2 {
				return ""
			}
			equiv, content := strings.ToLower(attrs["http-equiv"]), strings.ToLower(attrs["content"])
			if equiv == "content-script-type" && content == "text/javascript" ||
				equiv == "content-style-type" && content == "text/css" ||
				equiv == "content-type" && strings.ReplaceAll(content, " ", "") == "text/html;charset=utf-8" {
				continue
			}
			m := stubRefresh.FindStringSubmatch(attrs["content"])
			if refresh != "" || equiv != "refresh" || m == nil {
				return ""
			}
			refresh = stubTarget(m[1])
			if refresh == "" {
				return ""
			}
			continue
		case "script":
			if len(attrs) > 0 && (len(attrs) != 1 || !strings.EqualFold(attrs["type"], "text/javascript")) {
				return ""
			}
			if z.Next() != html.TextToken {
				return ""
			}
			script = string(z.Raw())
		default:
			return ""
		}
		stack = append(stack, tag)
	}
	if refresh != "" {
		if script != "" || onload != "" {
			return ""
		}
		return refresh
	}
	if onload == "" {
		return stubDestination(script)
	}
	return stubFunction(script, onload)
}

const (
	stubID       = `[A-Za-z_][A-Za-z_0-9]{0,47}`
	stubValue    = `(?:0|[1-9][0-9]{0,8}|"[A-Za-z_0-9]{0,48}"|'[A-Za-z_0-9]{0,48}')`
	stubPath     = `/[A-Za-z0-9_./~-]*`
	stubLocation = `(?:(?:top|window)\.)?(?:document\.)?location\.`
	stubQuoted   = `("` + stubPath + `"|'` + stubPath + `')`
)

var (
	stubDoctype  = regexp.MustCompile(`(?i)^html(?:\s+PUBLIC\s+"-//W3C//DTD [a-z0-9. ]+//EN"\s+"https?://www\.w3\.org/[a-z0-9./_-]+")?\s*$`)
	stubReserved = regexp.MustCompile(`^(window|document|location|top|undefined|Infinity|NaN|true|false|null|arguments|eval|` +
		`this|if|else|for|while|const|let|var|function|return|new|class|super|switch|case|default|break|continue|` +
		`do|try|finally|catch|throw|delete|in|instanceof|typeof|void|with|debugger|import|export|extends|enum|yield)$`)
	stubRefresh    = regexp.MustCompile(`(?i)^\s*0\s*;\s*url\s*=\s*(` + stubPath + `)\s*$`)
	stubAssignment = regexp.MustCompile(`^\s*` + stubLocation + `href\s*=\s*` + stubQuoted + `\s*;?\s*$`)
	stubReplace    = regexp.MustCompile(`^\s*` + stubLocation + `replace\(\s*` + stubQuoted + `\s*\)\s*;?\s*$`)
	stubCall       = regexp.MustCompile(`^\s*(?:javascript:\s*)?(` + stubID + `)\s*\(\s*\)\s*;?\s*$`)
	stubVar        = regexp.MustCompile(`^\s*var\s+(` + stubID + `)\s*=\s*(` + stubValue + `)\s*;`)
	stubFn         = regexp.MustCompile(`(?s)^\s*function\s+(` + stubID + `)\s*\(\s*\)\s*\{(.*)\}\s*;?\s*$`)
	stubIf         = regexp.MustCompile(`^\s*if\s*\(\s*(` + stubID + `)\s*(>|==)\s*(` + stubValue + `)\s*\)\s*\{([^{}]+)\}\s*else\b`)
	stubElse       = regexp.MustCompile(`^\s*\{([^{}]+)\}\s*$`)
)

func stubTarget(path string) string {
	if len(path) > 1024 || strings.Contains(path, "//") || strings.Contains(path+"/", "/../") || strings.Contains(path+"/", "/./") {
		return ""
	}
	return path
}

func stubDestination(s string) string {
	m := stubAssignment.FindStringSubmatch(s)
	if m == nil {
		m = stubReplace.FindStringSubmatch(s)
	}
	if m == nil {
		return ""
	}
	return stubTarget(m[1][1 : len(m[1])-1])
}

// Recognize just quoted flags and short decimal integers. Unknown values
// reject the entire stub, including conditions in unselected alternatives.
func stubCondition(lhs, op, rhs string) (bool, bool) {
	if lhs == "" || op == ">" && rhs != "0" {
		return false, false
	}
	a, b := strings.Trim(lhs, "'\""), strings.Trim(rhs, "'\"")
	if op == "==" && lhs != a && rhs != b {
		return a == b, true
	}
	x, err := strconv.ParseUint(a, 10, 32)
	y, err2 := strconv.ParseUint(b, 10, 32)
	if err != nil || err2 != nil {
		return false, false
	}
	if op == ">" {
		return x > 0, true
	}
	return x == y, true
}

func stubFunction(s, onload string) string {
	call := stubCall.FindStringSubmatch(onload)
	if call == nil || stubReserved.MatchString(call[1]) {
		return ""
	}
	vars := map[string]string{}
	for {
		m := stubVar.FindStringSubmatch(s)
		if m == nil {
			break
		}
		if len(vars) >= 8 || vars[m[1]] != "" || m[1] == call[1] || stubReserved.MatchString(m[1]) {
			return ""
		}
		vars[m[1]], s = m[2], s[len(m[0]):]
	}
	fn := stubFn.FindStringSubmatch(s)
	if fn == nil || fn[1] != call[1] {
		return ""
	}
	s = fn[2]
	var selected string
	for i := 0; i < 8; i++ {
		m := stubIf.FindStringSubmatch(s)
		if m == nil {
			return ""
		}
		match, ok := stubCondition(vars[m[1]], m[2], m[3])
		path := stubDestination(m[4])
		if !ok || path == "" {
			return ""
		}
		if match && selected == "" {
			selected = path
		}
		s = s[len(m[0]):]
		if last := stubElse.FindStringSubmatch(s); last != nil {
			fallback := stubDestination(last[1])
			if fallback == "" || selected == "" {
				return fallback
			}
			return selected
		}
	}
	return ""
}
