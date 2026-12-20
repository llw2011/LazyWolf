package main

import (
	"flag"
	"fmt"
	"io"

	"lazywolf/internal/paths"
	"lazywolf/internal/tlscert"
)

// cmdTLS: "tls pin" prints the console TLS pin from the data directory
// without starting anything (no lock: it only reads the certificate, and
// the key to check that it matches).
func cmdTLS(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "pin" {
		fmt.Fprintln(stderr, "usage: lazywolf tls pin [-q] [-data <dir>]")
		return 2
	}
	fs := flag.NewFlagSet("tls pin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quiet := fs.Bool("q", false, "print only the SPKI pin")
	dataFlag := fs.String("data", "", dataFlagHelp)
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	dir, err := paths.Resolve(*dataFlag)
	if err != nil {
		fmt.Fprintf(stderr, "data: %v\n", err)
		return 2
	}
	in := tlscert.Inspect(dir)
	switch {
	case !in.Present:
		fmt.Fprintf(stderr, "no console TLS certificate in %s yet: the first 'lazywolf run -allow-lan' creates it\n", dir)
		return 1
	case in.Err != nil:
		fmt.Fprintf(stderr, "console TLS certificate unreadable: %v\n", in.Err)
		return 1
	}
	if *quiet {
		fmt.Fprintln(stdout, in.Pin)
		return 0
	}
	fmt.Fprintf(stdout, "TLS public key SHA-256 (SPKI pin): %s\n", in.Pin)
	fmt.Fprintf(stdout, "TLS certificate SHA-256 fingerprint: %s\n", in.Fingerprint)
	fmt.Fprintf(stdout, "  expires %s; the pin stays the same when the certificate is renewed\n", in.NotAfter.Format("2006-01-02"))
	fmt.Fprintf(stdout, "  client: lazywolf client claim <https://host:port/claim/...> -tls-spki-sha256 %s\n", in.Pin)
	if in.KeyErr != nil {
		fmt.Fprintf(stdout, "  [warn] key: %v; the next 'run -allow-lan' generates a new key (new pin)\n", in.KeyErr)
	}
	return 0
}
