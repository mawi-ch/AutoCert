package crypto

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/argon2"
)

// PortableBackup is the content of a backup download: everything needed to restore AutoCert on a new server.
// The master key is included because all sealed secrets in the state are encrypted with it.
type PortableBackup struct {
	CreatedAt    time.Time       `json:"created_at"`
	Version      string          `json:"version"`
	MasterKey    []byte          `json:"master_key"`
	DBEncryption bool            `json:"db_encryption"`
	State        json.RawMessage `json:"state"`
	Audit        json.RawMessage `json:"audit"`
	CertEvents   json.RawMessage `json:"cert_events,omitempty"` // certificate timelines; absent in older backups
}

type portableKDF struct {
	Alg  string `json:"alg"`
	Salt []byte `json:"salt"`
	T    uint32 `json:"t"`
	M    uint32 `json:"m"` // KiB
	P    uint8  `json:"p"`
}

type portableFile struct {
	Version int         `json:"v"`
	KDF     portableKDF `json:"kdf"`
	Data    *SealedBlob `json:"data"`
}

var portableAADv3 = []byte("autocert-portable-backup:v3")

func portableAADv4(kdf portableKDF) []byte {
	return []byte(fmt.Sprintf("autocert-portable-backup:v4:%s:%x:%d:%d:%d", kdf.Alg, kdf.Salt, kdf.T, kdf.M, kdf.P))
}

// SealPortableBackup encrypts state, audit chain, certificate timelines and master key with a password (Argon2id + AES-256-GCM).
// The file can be restored without the server and without a master key file – the password is the only key.
func (v *EnvelopeVault) SealPortableBackup(state, auditJSON, certEventsJSON []byte, version, password string) ([]byte, error) {
	payload, err := json.Marshal(PortableBackup{
		CreatedAt: time.Now().UTC(), Version: version, MasterKey: v.masterKEK,
		DBEncryption: v.IsEncryptionEnabled(), State: state, Audit: auditJSON, CertEvents: certEventsJSON,
	})
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(payload)
	kdf := portableKDF{Alg: "argon2id", Salt: make([]byte, 16), T: 3, M: 64 * 1024, P: 4}
	if _, err := rand.Read(kdf.Salt); err != nil {
		return nil, err
	}
	argon2Sem <- struct{}{}
	key := argon2.IDKey([]byte(password), kdf.Salt, kdf.T, kdf.M, kdf.P, KeySize)
	<-argon2Sem
	defer ZeroBytes(key)
	data, err := sealGCM(key, payload, portableAADv4(kdf))
	if err != nil {
		return nil, err
	}
	return json.Marshal(portableFile{Version: 4, KDF: kdf, Data: data})
}

// OpenPortableBackup decrypts a backup download. A wrong password and a modified file cannot be
// told apart (GCM authentication fails). Supports both v4 (KDF-bound AAD) and legacy v3 files.
func OpenPortableBackup(file []byte, password string) (*PortableBackup, error) {
	var f portableFile
	if err := json.Unmarshal(file, &f); err != nil || (f.Version != 4 && f.Version != 3) || f.Data == nil || f.KDF.Alg != "argon2id" || len(f.KDF.Salt) < 16 {
		return nil, errors.New("not an AutoCert backup file (format v3/v4)")
	}
	// Upper limits against manipulated parameters (memory/CPU), far above the written values.
	if f.KDF.T == 0 || f.KDF.T > 10 || f.KDF.M == 0 || f.KDF.M > 1024*1024 || f.KDF.P == 0 || f.KDF.P > 16 {
		return nil, errors.New("invalid KDF parameters in the backup")
	}
	argon2Sem <- struct{}{}
	key := argon2.IDKey([]byte(password), f.KDF.Salt, f.KDF.T, f.KDF.M, f.KDF.P, KeySize)
	<-argon2Sem
	defer ZeroBytes(key)
	aad := portableAADv4(f.KDF)
	if f.Version == 3 {
		aad = portableAADv3
	}
	plain, err := openGCM(key, f.Data, aad)
	if err != nil {
		return nil, errors.New("wrong password or damaged file")
	}
	defer ZeroBytes(plain)
	var b PortableBackup
	if err := json.Unmarshal(plain, &b); err != nil || len(b.MasterKey) != KeySize || len(b.State) == 0 {
		return nil, errors.New("backup content incomplete")
	}
	return &b, nil
}
