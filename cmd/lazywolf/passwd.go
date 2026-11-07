package main

import (
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"lazywolf/internal/audit"
	"lazywolf/internal/auth"
	"lazywolf/internal/lock"
	"lazywolf/internal/paths"
	"lazywolf/internal/store"
)

// cmdPasswd sets the console admin password. It takes the instance lock,
// so it refuses while 'run' is active: sessions live in the running
// process, and a restart ends them all.
func cmdPasswd(args []string) int {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	dataFlag := fs.String("data", "", dataFlagHelp)
	_ = fs.Parse(args)
	dataDir, err := paths.Resolve(*dataFlag)
	if err != nil {
		log.Printf("data: %v", err)
		return 2
	}
	if err := paths.Ensure(dataDir); err != nil {
		log.Printf("data: %v", err)
		return 1
	}
	lk, err := lock.Acquire(lock.Path(dataDir))
	if errors.Is(err, lock.ErrHeld) {
		log.Printf("LazyWolf is running on this data dir; stop it first, then run 'lazywolf passwd' again")
		return 1
	} else if err != nil {
		log.Printf("single-instance lock: %v", err)
		return 1
	}
	defer lk.Release()
	st, err := store.Open(dataDir)
	if err != nil {
		log.Printf("%v", err)
		return 1
	}
	defer st.Close()
	result, committedError, uncertain := setPasswordWithStatus(st, readSecretLine, os.Stderr, auth.DefaultParams)
	// Logging must not change the command outcome or imply a password was
	// rolled back after a committed or uncertain write.
	if err := auditPasswordChange(dataDir, result, committedError, uncertain); err != nil {
		log.Printf("WARN audit record for password operation could not be saved")
	}
	return result
}

func auditPasswordChange(dir string, result int, committedError, uncertain bool) error {
	if committedError && uncertain {
		return errors.New("ambiguous password audit outcome")
	}
	w, err := audit.Open(dir)
	if err != nil {
		return err
	}
	outcome := audit.OutcomeFailure
	if uncertain {
		outcome = audit.OutcomeUncertain
	} else if result == 0 || committedError {
		outcome = audit.OutcomeSuccess
	}
	err = w.WriteAudit(audit.AuditEvent{Actor: audit.ActorSystem, Action: audit.ActionPasswordUpdate, Outcome: outcome, PostCommitError: committedError})
	return errors.Join(err, w.Close())
}

// readFunc reads one secret line after printing prompt; interactive is
// false when input is not a console (then no confirmation is asked).
type readFunc func(prompt string) (line []byte, interactive bool, err error)

// setPassword asks for the new password (twice when interactive), checks
// the policy and stores its argon2id hash. Only fixed messages are
// printed; the password is never echoed, logged or stored.
type passwordStore interface {
	HasAdminPassword() bool
	SetAdminPasswordHash(string) error
}

func setPassword(st passwordStore, read readFunc, out io.Writer, p auth.Params) int {
	result, _, _ := setPasswordWithStatus(st, read, out, p)
	return result
}

// A committed error means the new password is already active even though
// the later secrets update failed. Keep the nonzero exit code, and identify
// the committed state separately for the operator and the audit record.
func setPasswordWithStatus(st passwordStore, read readFunc, out io.Writer, p auth.Params) (int, bool, bool) {
	if st.HasAdminPassword() {
		fmt.Fprintln(out, "An admin password is already set; it will be replaced.")
	}
	fmt.Fprintf(out, "The password needs at least %d characters.\n", auth.MinPasswordRunes)
	pw, interactive, err := read("New admin password: ")
	defer clear(pw)
	if err != nil {
		fmt.Fprintf(out, "cannot read the password: %v\n", err)
		return 1, false, false
	}
	if err := auth.CheckPolicy(pw); err != nil {
		fmt.Fprintf(out, "%v\n", err)
		return 1, false, false
	}
	if interactive {
		again, _, err := read("Repeat it: ")
		defer clear(again)
		if err != nil {
			fmt.Fprintf(out, "cannot read the password: %v\n", err)
			return 1, false, false
		}
		if subtle.ConstantTimeCompare(pw, again) != 1 {
			fmt.Fprintln(out, "the passwords do not match; nothing changed")
			return 1, false, false
		}
	}
	h, err := auth.Hash(pw, p)
	if err != nil {
		fmt.Fprintf(out, "%v\n", err)
		return 1, false, false
	}
	if err := st.SetAdminPasswordHash(h); err != nil {
		var committed *store.CommittedError
		if errors.As(err, &committed) {
			fmt.Fprintln(out, "admin password was changed, but updating encrypted secrets failed; inspect the data directory before retrying")
			return 1, true, false
		}
		var uncertain *store.SecretsWriteUncertainError
		if errors.As(err, &uncertain) {
			var stateUncertain *store.StateWriteUncertainError
			if errors.As(err, &stateUncertain) {
				fmt.Fprintln(out, "admin password and state on disk may have changed; back up the data directory and inspect it before opening or retrying")
				return 1, false, true
			}
			fmt.Fprintln(out, "admin password may have changed on disk; the result is uncertain. Verify the password after restarting; do not retry blindly")
			return 1, false, true
		}
		fmt.Fprintf(out, "%v\n", err)
		return 1, false, false
	}
	fmt.Fprintln(out, "admin password set; start LazyWolf with 'lazywolf run' and log in to the console")
	return 0, false, false
}

// readLine reads up to '\n' one byte at a time (no read-ahead buffer
// keeps a copy), drops a trailing '\r', and caps the length.
func readLine(r io.Reader) ([]byte, error) {
	out := make([]byte, 0, auth.MaxPasswordBytes+2) // never regrown, so no stray copies
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				break
			}
			if len(out) == cap(out) {
				clear(out)
				return nil, errors.New("input line too long")
			}
			out = append(out, b[0])
			continue
		}
		if err == io.EOF {
			if len(out) == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			break
		}
		if err != nil {
			clear(out)
			return nil, err
		}
	}
	if len(out) > 0 && out[len(out)-1] == '\r' {
		out = out[:len(out)-1]
	}
	return out, nil
}
