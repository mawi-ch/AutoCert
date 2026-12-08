package crypto

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/crypto/argon2"
)

// PortableBackup ist der Inhalt eines Backup-Downloads: alles, um AutoCert auf einem neuen Server wiederherzustellen.
// Der Master-Key ist enthalten, weil alle versiegelten Geheimnisse im Zustand mit ihm verschlüsselt sind.
type PortableBackup struct {
	CreatedAt    time.Time       `json:"created_at"`
	Version      string          `json:"version"`
	MasterKey    []byte          `json:"master_key"`
	DBEncryption bool            `json:"db_encryption"`
	State        json.RawMessage `json:"state"`
	Audit        json.RawMessage `json:"audit"`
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

var portableAAD = []byte("autocert-portable-backup:v3")

// SealPortableBackup verschlüsselt Zustand, Audit-Kette und Master-Key mit einem Passwort (Argon2id + AES-256-GCM).
// Die Datei ist ohne den Server und ohne Master-Key-Datei wiederherstellbar – das Passwort ist der einzige Schlüssel.
func (v *EnvelopeVault) SealPortableBackup(state, auditJSON []byte, version, password string) ([]byte, error) {
	payload, err := json.Marshal(PortableBackup{
		CreatedAt: time.Now().UTC(), Version: version, MasterKey: v.masterKEK,
		DBEncryption: v.IsEncryptionEnabled(), State: state, Audit: auditJSON,
	})
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(payload)
	kdf := portableKDF{Alg: "argon2id", Salt: make([]byte, 16), T: 3, M: 64 * 1024, P: 4}
	if _, err := rand.Read(kdf.Salt); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(password), kdf.Salt, kdf.T, kdf.M, kdf.P, KeySize)
	defer ZeroBytes(key)
	data, err := sealGCM(key, payload, portableAAD)
	if err != nil {
		return nil, err
	}
	return json.Marshal(portableFile{Version: 3, KDF: kdf, Data: data})
}

// OpenPortableBackup entschlüsselt einen Backup-Download. Ein falsches Passwort und eine veränderte Datei sind nicht
// unterscheidbar (GCM-Authentifizierung schlägt fehl).
func OpenPortableBackup(file []byte, password string) (*PortableBackup, error) {
	var f portableFile
	if err := json.Unmarshal(file, &f); err != nil || f.Version != 3 || f.Data == nil || f.KDF.Alg != "argon2id" || len(f.KDF.Salt) < 16 {
		return nil, errors.New("keine AutoCert-Backup-Datei (Format v3)")
	}
	// Obergrenzen gegen manipulierte Parameter (Speicher/CPU), weit über den geschriebenen Werten.
	if f.KDF.T == 0 || f.KDF.T > 10 || f.KDF.M == 0 || f.KDF.M > 1024*1024 || f.KDF.P == 0 || f.KDF.P > 16 {
		return nil, errors.New("ungültige KDF-Parameter im Backup")
	}
	key := argon2.IDKey([]byte(password), f.KDF.Salt, f.KDF.T, f.KDF.M, f.KDF.P, KeySize)
	defer ZeroBytes(key)
	plain, err := openGCM(key, f.Data, portableAAD)
	if err != nil {
		return nil, errors.New("falsches Passwort oder beschädigte Datei")
	}
	defer ZeroBytes(plain)
	var b PortableBackup
	if err := json.Unmarshal(plain, &b); err != nil || len(b.MasterKey) != KeySize || len(b.State) == 0 {
		return nil, errors.New("Backup-Inhalt unvollständig")
	}
	return &b, nil
}
