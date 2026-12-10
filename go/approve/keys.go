package approve

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
	"io"
	"os"
	"strings"
)

// Key is one enrolled approval key.
type Key struct {
	Name         string // [a-z0-9-]{1,32}
	CredentialID []byte
	PublicKey    *ecdsa.PublicKey // P-256
}

// maxKeyFile bounds what LoadKeys reads.
const maxKeyFile = 1 << 20

// LoadKeys reads and parses the enrolled keys file at path.
func LoadKeys(path string) ([]Key, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyFile, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyFile, err)
	}
	if len(data) > maxKeyFile {
		return nil, ErrKeyFileTooLarge
	}
	return ParseKeys(data)
}

// ParseKeys parses an enrolled keys file: one key per line,
//
//	<name> <credid-b64url> <pubkey-b64url>
//
// single spaces, every line ending in a newline, no blank lines, no
// comments. <pubkey> is the 65-byte uncompressed SEC1 P-256 point
// (0x04 || X || Y), which must be on the curve. Names, credential ids and
// public keys must each be unique. An empty file is an error: a server
// with no keys enrolled would refuse everything, and that is a mistake in
// its configuration, not a state to run in.
func ParseKeys(data []byte) ([]Key, error) {
	if len(data) == 0 {
		return nil, ErrKeyFileEmpty
	}
	if data[len(data)-1] != '\n' {
		return nil, fmt.Errorf("%w (the last line has no newline)", ErrKeyLine)
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	keys := make([]Key, 0, len(lines))
	names := map[string]bool{}
	creds := map[string]bool{}
	points := map[string]bool{}
	for i, line := range lines {
		n := i + 1
		k, point, err := parseKeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		switch {
		case names[k.Name]:
			return nil, fmt.Errorf("line %d: %w", n, ErrKeyDuplicateName)
		case creds[string(k.CredentialID)]:
			return nil, fmt.Errorf("line %d: %w", n, ErrKeyDuplicateCred)
		case points[string(point)]:
			return nil, fmt.Errorf("line %d: %w", n, ErrKeyDuplicatePoint)
		}
		names[k.Name], creds[string(k.CredentialID)], points[string(point)] = true, true, true
		keys = append(keys, k)
	}
	return keys, nil
}

func parseKeyLine(line string) (Key, []byte, error) {
	f := strings.Split(line, " ")
	if len(f) != 3 {
		return Key{}, nil, ErrKeyLine
	}
	if !keyName.MatchString(f[0]) {
		return Key{}, nil, ErrKeyName
	}
	cred, err := decodeField(f[1], MaxCredentialIDChars)
	if err != nil {
		return Key{}, nil, ErrKeyCredentialID
	}
	point, err := decodeField(f[2], 87) // 65 bytes
	if err != nil || len(point) != 65 || point[0] != 0x04 {
		return Key{}, nil, ErrKeyPublicKey
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return Key{}, nil, ErrKeyPublicKey
	}
	return Key{Name: f[0], CredentialID: cred, PublicKey: pub}, point, nil
}

// FormatKey is the key file line for k (with its newline).
func FormatKey(k Key) (string, error) {
	point, err := k.PublicKey.Bytes()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %s %s\n", k.Name, b64.EncodeToString(k.CredentialID), b64.EncodeToString(point)), nil
}

// lookup returns the key whose credential id is id.
func lookup(keys []Key, id []byte) (Key, bool) {
	for _, k := range keys {
		if bytes.Equal(k.CredentialID, id) {
			return k, true
		}
	}
	return Key{}, false
}
