package store

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"lazywolf/internal/auth"
	"lazywolf/internal/keys"
	"lazywolf/internal/secret"
)

// Secrets file names inside the data directory.
const (
	SecretsFile       = "secrets.dpapi"
	SecretsBackupName = "secrets.dpapi.bak"
)

// secretsVersion is the version of the JSON document inside the blob.
// v2 added "admin_password" (the console admin's argon2id hash). A v1
// document is read as v2 without an admin password and rewritten as v2 on
// the next secrets write; v2 is refused by older builds, which would
// otherwise drop the field on their next write.
const secretsVersion = 2

// sealLabel is the DPAPI description / entropy label of secrets.dpapi.
const sealLabel = SecretsFile

// seal and unseal encrypt the secrets document. They are variables only so
// tests on platforms without DPAPI can substitute a stand-in; production
// code never changes them.
var (
	seal   = secret.ProtectMachine
	unseal = secret.Unprotect
)

// vault is the decrypted content of secrets.dpapi: the server private key,
// one PSK per non-revoked device, keyed by device ID, and the console admin
// password hash. Key material is held as fixed-size arrays and wiped with
// wipe; it is never converted to string. The admin hash is a salted
// argon2id string (not the password); it is kept here rather than in
// state.json so it is DPAPI-protected against offline guessing.
type vault struct {
	server    keys.PrivateKey
	hasServer bool
	psks      map[string]keys.PresharedKey
	admin     string // "$argon2id$..." or "" (not set)
	relay     []byte // 32-byte LWRP HELLO secret; nil = unset
}

func (v *vault) clone() vault {
	c := vault{server: v.server, hasServer: v.hasServer, admin: v.admin, psks: make(map[string]keys.PresharedKey, len(v.psks)), relay: append([]byte(nil), v.relay...)}
	for id, k := range v.psks {
		c.psks[id] = k
	}
	return c
}

func (v *vault) del(id string) {
	if k, ok := v.psks[id]; ok {
		k.Zero()
		v.psks[id] = k // overwrite the stored copy before dropping it
		delete(v.psks, id)
	}
}

// wipe zeroes all key material (best effort: copies made by crypto/ecdh
// or the garbage collector are out of reach).
func (v *vault) wipe() {
	v.server.Zero()
	v.hasServer = false
	v.admin = ""
	clear(v.relay)
	v.relay = nil
	for id := range v.psks {
		v.del(id)
	}
}

// gains reports whether v holds a key (or admin hash) that old does not
// (so secrets must be written before state).
func (v *vault) gains(old *vault) bool {
	if v.hasServer && (!old.hasServer || v.server != old.server) {
		return true
	}
	if v.admin != "" && v.admin != old.admin {
		return true
	}
	if len(v.relay) > 0 && (len(old.relay) != len(v.relay) || !bytesEqual(v.relay, old.relay)) {
		return true
	}
	if len(v.relay) == 0 && len(old.relay) > 0 {
		// clearing the secret is also a gain that must be persisted
		return true
	}
	for id, k := range v.psks {
		if ok, found := old.psks[id]; !found || ok != k {
			return true
		}
	}
	return false
}

func (v *vault) equal(o *vault) bool {
	return !v.gains(o) && !o.gains(v)
}

// encode renders the vault as JSON by hand into one []byte, so no key
// material passes through strings or encoding/json's pooled buffers. The
// caller must clear the result.
//
//	{"version":2,"server_private_key":"<b64>","psks":{"dev_…":"<b64>",…}}
func (v *vault) encode() []byte {
	b := make([]byte, 0, 96+len(v.psks)*80)
	b = fmt.Appendf(b, `{"version":%d,"server_private_key":`, secretsVersion)
	if v.hasServer {
		b = append(b, '"')
		b = v.server.AppendBase64(b)
		b = append(b, '"')
	} else {
		b = append(b, "null"...)
	}
	b = append(b, `,"psks":{`...)
	ids := make([]string, 0, len(v.psks))
	for id := range v.psks {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for i, id := range ids {
		if i > 0 {
			b = append(b, ',')
		}
		q, _ := json.Marshal(id) // device IDs are public
		b = append(b, q...)
		b = append(b, ':', '"')
		k := v.psks[id]
		b = k.AppendBase64(b)
		k.Zero()
		b = append(b, '"')
	}
	b = append(b, '}')
	if v.admin != "" {
		q, _ := json.Marshal(v.admin) // a salted hash, not the password
		b = append(b, `,"admin_password":`...)
		b = append(b, q...)
	}
	if len(v.relay) > 0 {
		b = append(b, `,"relay_secret":"`...)
		b = appendBase64(b, v.relay)
		b = append(b, '"')
	}
	return append(b, '}')
}

// decodeVault parses the plaintext document. encoding/json decodes the
// base64 strings straight into []byte, which are copied into key arrays
// and cleared.
func decodeVault(plain []byte) (vault, error) {
	var doc struct {
		Version          int               `json:"version"`
		ServerPrivateKey []byte            `json:"server_private_key"`
		PSKs             map[string][]byte `json:"psks"`
		AdminPassword    string            `json:"admin_password"`
		RelaySecret      []byte            `json:"relay_secret"`
	}
	defer func() {
		clear(doc.ServerPrivateKey)
		clear(doc.RelaySecret)
		for _, b := range doc.PSKs {
			clear(b)
		}
	}()
	if err := json.Unmarshal(plain, &doc); err != nil {
		return vault{}, fmt.Errorf("%w: %s content is not valid JSON", ErrSecrets, SecretsFile) // no detail: it could quote key bytes
	}
	if doc.Version != secretsVersion && doc.Version != 1 {
		return vault{}, fmt.Errorf("%w: %s has unsupported version %d", ErrSecrets, SecretsFile, doc.Version)
	}
	if doc.Version == 1 && doc.AdminPassword != "" {
		return vault{}, fmt.Errorf("%w: %s v1 cannot hold an admin password", ErrSecrets, SecretsFile)
	}
	if doc.AdminPassword != "" && auth.Check(doc.AdminPassword) != nil {
		return vault{}, fmt.Errorf("%w: admin password hash is malformed (set it again with 'lazywolf passwd')", ErrSecrets)
	}
	v := vault{psks: make(map[string]keys.PresharedKey, len(doc.PSKs)), admin: doc.AdminPassword}
	if doc.RelaySecret != nil {
		if len(doc.RelaySecret) != 32 {
			return vault{}, fmt.Errorf("%w: relay secret has the wrong length", ErrSecrets)
		}
		v.relay = append([]byte(nil), doc.RelaySecret...)
	}
	if doc.ServerPrivateKey != nil {
		if len(doc.ServerPrivateKey) != keys.Len {
			return vault{}, fmt.Errorf("%w: server private key has the wrong length", ErrSecrets)
		}
		copy(v.server[:], doc.ServerPrivateKey)
		v.hasServer = true
	}
	for id, b := range doc.PSKs {
		if len(b) != keys.Len {
			v.wipe()
			return vault{}, fmt.Errorf("%w: PSK for %q has the wrong length", ErrSecrets, id)
		}
		var k keys.PresharedKey
		copy(k[:], b)
		v.psks[id] = k
		k.Zero()
	}
	return v, nil
}

// openVault decrypts and parses a secrets.dpapi blob.
func openVault(blob []byte) (vault, error) {
	plain, err := unseal(blob, sealLabel)
	if err != nil {
		// Windows error texts end with "."; trim it because callers append
		// further sentences.
		msg := strings.TrimRight(strings.TrimSpace(err.Error()), ".")
		return vault{}, fmt.Errorf("%w: cannot decrypt %s: %s", ErrSecrets, SecretsFile, msg)
	}
	defer clear(plain)
	return decodeVault(plain)
}

// afterSecretsWrite is a no-op in production. Tests use it to model an I/O
// error reported after the atomic replacement has already taken effect.
var afterSecretsWrite = func() error { return nil }

// saveSecrets encrypts v and writes secrets.dpapi atomically, keeping one
// secrets.dpapi.bak. The plaintext is cleared before returning.
func (s *Store) saveSecrets(v *vault) error {
	plain := v.encode()
	blob, err := seal(plain, sealLabel)
	clear(plain)
	if err != nil {
		return fmt.Errorf("store: encrypt %s: %w", SecretsFile, err)
	}
	if err := writeAtomic(s.dir, SecretsFile, SecretsBackupName, blob); err != nil {
		return err
	}
	return afterSecretsWrite()
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
