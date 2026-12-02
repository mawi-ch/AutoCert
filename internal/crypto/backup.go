package crypto

import (
	"crypto/rand"
	"encoding/json"
	"errors"
)

// BackupEnvelope ist das Dateiformat verschlüsselter Backups (immer AES-256-GCM, unabhängig vom DB-Feld-Modus).
type BackupEnvelope struct {
	Version int         `json:"v"`
	DEK     *SealedBlob `json:"dek"`  // mit dem Master-KEK versiegelter Einmal-Schlüssel
	Data    *SealedBlob `json:"data"` // Snapshot, versiegelt mit dem Einmal-Schlüssel
}

var backupAAD = []byte("autocert-backup:v2")

// SealBackup verschlüsselt einen Snapshot immer mit AES-256-GCM (frischer DEK je Backup, vom Master-KEK umhüllt).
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

// OpenBackup entschlüsselt und authentifiziert eine Backup-Datei (auch zur Prüfung direkt nach dem Schreiben).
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
