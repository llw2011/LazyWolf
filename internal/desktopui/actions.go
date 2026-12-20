package desktopui

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
)

var sshUser = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

const openSSHClient = `OpenSSH\ssh.exe`

// launchTarget accepts only the loopback endpoints allocated by this client.
// It never passes server-provided names or command text to a shell.
func launchTarget(kind, address, username string) (file, args string, err error) {
	a, e := netip.ParseAddrPort(address)
	if e != nil || a.Addr() != netip.MustParseAddr("127.0.0.1") || a.Port() == 0 {
		return "", "", errors.New("invalid local service")
	}
	switch kind {
	case "http", "https":
		u := url.URL{Scheme: kind, Host: a.String(), Path: "/"}
		return u.String(), "", nil
	case "rdp":
		return "mstsc.exe", "/v:" + a.String(), nil
	case "ssh":
		if !sshUser.MatchString(username) {
			return "", "", errors.New("invalid SSH user")
		}
		return openSSHClient, "-p " + strconv.Itoa(int(a.Port())) + " " + username + "@127.0.0.1", nil
	}
	return "", "", errors.New("choose a service application")
}
