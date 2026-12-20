package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"lazywolf/internal/claimuri"
)

// A claim link or claim code pasted into the wrong place must never be
// echoed back: it holds a one-time token (claimuri.NotA). These guards
// run before the flag package or any other code could repeat it.

// pastedFlagArg refuses a flag argument that holds a claim link or code
// ("-x=https://host:port/claim/..."): the flag package would repeat it in
// "flag provided but not defined" or "invalid value" errors. valueFlags
// are flags whose Set can fail (the flag package then repeats the value
// given as the next argument too: "invalid value %q for flag"); values
// of other flags are checked where they are used.
func pastedFlagArg(where string, args []string, stderr io.Writer, valueFlags ...string) bool {
	for i, a := range args {
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		if claimuri.LooksLikeClaim(a) {
			fmt.Fprintf(stderr, "%s: a flag argument: %s\n", where, claimuri.NotA("a flag"))
			return true
		}
		if slices.Contains(valueFlags, strings.TrimLeft(a, "-")) && i+1 < len(args) && claimuri.LooksLikeClaim(args[i+1]) {
			fmt.Fprintf(stderr, "%s: %s: %s\n", where, a, claimuri.NotA("a value for this flag"))
			return true
		}
	}
	return false
}

// pastedArg refuses any claim-like argument, for the commands that never
// take a link or code (run, doctor, passwd, firewall, tls).
func pastedArg(where string, args []string, stderr io.Writer) bool {
	for _, a := range args {
		if claimuri.LooksLikeClaim(a) {
			fmt.Fprintf(stderr, "%s: an argument: %s\n", where, claimuri.NotA("an argument of this command"))
			return true
		}
	}
	return false
}
