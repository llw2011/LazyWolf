// Package auth hashes and verifies the console admin password (argon2id).
// It holds no state; the hash lives in secrets.dpapi.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Params are argon2id cost parameters. They are stored with every hash so
// they can be raised later without invalidating existing passwords.
type Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
}

// DefaultParams follow RFC 9106 §4 (second recommended option: 64 MiB,
// t=3, p=4). Tests lower them.
var DefaultParams = Params{Memory: 64 * 1024, Time: 3, Threads: 4}

const (
	saltLen = 16
	keyLen  = 32

	// MinPasswordRunes and MaxPasswordBytes bound an acceptable password.
	MinPasswordRunes = 12
	MaxPasswordBytes = 256

	// Bounds accepted when parsing a stored hash, so a damaged or crafted
	// secrets file cannot make verification allocate gigabytes.
	maxMemory  = 1 << 20 // 1 GiB in KiB
	maxTime    = 16
	maxThreads = 16
)

// ErrMalformed reports a stored hash that is not a valid argon2id string.
var ErrMalformed = errors.New("auth: malformed password hash")

// CheckPolicy rejects passwords that are too short, too long or not UTF-8.
// The error never contains the password.
func CheckPolicy(pw []byte) error {
	switch {
	case !utf8.Valid(pw):
		return errors.New("password must be valid UTF-8 text")
	case len(pw) > MaxPasswordBytes:
		return fmt.Errorf("password is longer than %d bytes", MaxPasswordBytes)
	case utf8.RuneCount(pw) < MinPasswordRunes:
		return fmt.Errorf("password must be at least %d characters", MinPasswordRunes)
	case strings.TrimSpace(string(pw)) == "":
		return errors.New("password must not be blank")
	}
	return nil
}

// Hash returns a PHC-style argon2id string with a fresh random salt:
// $argon2id$v=19$m=<KiB>,t=<n>,p=<n>$<salt b64>$<key b64>
func Hash(pw []byte, p Params) (string, error) {
	if err := p.check(); err != nil {
		return "", err
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey(pw, salt, p.Time, p.Memory, p.Threads, keyLen)
	defer clear(key)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// Check validates a stored hash string without computing anything.
func Check(encoded string) error {
	_, _, _, err := parse(encoded)
	return err
}

// Verify reports whether pw matches the stored hash. The comparison of the
// derived keys is constant-time.
func Verify(encoded string, pw []byte) (bool, error) {
	p, salt, want, err := parse(encoded)
	if err != nil {
		return false, err
	}
	got := argon2.IDKey(pw, salt, p.Time, p.Memory, p.Threads, uint32(len(want)))
	defer clear(got)
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

func (p Params) check() error {
	if p.Threads < 1 || p.Threads > maxThreads || p.Time < 1 || p.Time > maxTime ||
		p.Memory < 8*uint32(p.Threads) || p.Memory > maxMemory {
		return fmt.Errorf("auth: argon2id parameters out of range (m=%d t=%d p=%d)", p.Memory, p.Time, p.Threads)
	}
	return nil
}

func parse(encoded string) (Params, []byte, []byte, error) {
	f := strings.Split(encoded, "$")
	if len(f) != 6 || f[0] != "" || f[1] != "argon2id" || f[2] != "v="+strconv.Itoa(argon2.Version) {
		return Params{}, nil, nil, ErrMalformed
	}
	var p Params
	for i, kv := range strings.Split(f[3], ",") {
		name, val, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(val, 10, 32)
		if !ok || err != nil || name != [...]string{"m", "t", "p"}[min(i, 2)] || i > 2 {
			return Params{}, nil, nil, ErrMalformed
		}
		switch i {
		case 0:
			p.Memory = uint32(n)
		case 1:
			p.Time = uint32(n)
		case 2:
			if n > 255 {
				return Params{}, nil, nil, ErrMalformed
			}
			p.Threads = uint8(n)
		}
	}
	if p.check() != nil {
		return Params{}, nil, nil, ErrMalformed
	}
	b64 := base64.RawStdEncoding
	salt, err1 := b64.DecodeString(f[4])
	key, err2 := b64.DecodeString(f[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(salt) > 64 || len(key) < 16 || len(key) > 64 {
		return Params{}, nil, nil, ErrMalformed
	}
	return p, salt, key, nil
}
