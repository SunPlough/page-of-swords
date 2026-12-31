package investigate

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"strings"
	"time"
)

// Account 是一个可以登录的账号。
type Account struct {
	Name  string `json:"name"`
	Admin bool   `json:"admin"`
	// LastLogon 目前只在 Windows 上提供。
	LastLogon time.Time `json:"last_logon,omitzero"`
	Keys      []SSHKey  `json:"ssh_keys,omitempty"`
}

// SSHKey 是允许登录的公钥。只提供指纹，可以用 ssh-keygen -l 对照。
type SSHKey struct {
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
	// FileModifiedAt 是公钥所在文件的修改时间。
	FileModifiedAt time.Time `json:"file_modified_at"`
}

// readKeys 读取 authorized_keys，文件不存在时返回空。
func readKeys(path string) ([]SSHKey, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []SSHKey
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		for i, field := range fields { // 公钥类型之前可能有选项
			if strings.HasPrefix(line, "#") || i+1 >= len(fields) || !isKeyType(field) {
				continue
			}
			if raw, err := base64.StdEncoding.DecodeString(fields[i+1]); err == nil {
				sum := sha256.Sum256(raw)
				keys = append(keys, SSHKey{
					Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
					Comment:     strings.Join(fields[i+2:], " "), FileModifiedAt: info.ModTime().Truncate(time.Second),
				})
			}
			break
		}
	}
	return keys, nil
}

func isKeyType(s string) bool {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-") || strings.HasPrefix(s, "sk-")
}
