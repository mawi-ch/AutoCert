package crypto

import (
	"crypto/rand"
	"encoding/json"
	"errors"
)

// BackupEnvelope is the file format of encrypted backups (always AES-256-GCM, independent of the DB field mode).
type BackupEnvelope struct {
	Version int         `json:"v"`
	DEK     *SealedBlob `json:"dek"`  // one-time key sealed with the master KEK
	Data    *SealedBlob `json:"data"` // snapshot, sealed with the one-time key
}

var backupAAD = []byte("autocert-backup:v2")

// SealBackup always encrypts a snapshot with AES-256-GCM (fresh DEK per backup, wrapped by the master KEK).
func (v *EnvelopeVault) SealBackup(snapshot []byte) ([]byte, error) {
	dek := make([]byte, KeySize)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	defer ZeroBytes(dek)
	wrapped, err := sealGCM(v.masterKEK, dek, []byte("backup-dek"))
	if err != nil {
		return nil, err
	}
	data, err := sealGCM(dek, snapshot, backupAAD)
	if err != nil {
		return nil, err
	}
	return json.Marshal(BackupEnvelope{Version: 2, DEK: wrapped, Data: data})
}

// OpenBackup decrypts and authenticates a backup file (also for verification right after writing).
func (v *EnvelopeVault) OpenBackup(file []byte) ([]byte, error) {
	var env BackupEnvelope
	if err := json.Unmarshal(file, &env); err != nil || env.Version != 2 || env.DEK == nil || env.Data == nil {
		return nil, errors.New("ungültiges Backup-Format")
	}
	dek, err := openGCM(v.masterKEK, env.DEK, []byte("backup-dek"))
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(dek)
	return openGCM(dek, env.Data, backupAAD)
}
