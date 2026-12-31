package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/hostfile"
	"github.com/SunPlough/page-of-swords/project/internal/store"
)

const (
	maxAttempts = 5        // 文件被占用时的重试次数，每秒一次
	maxHashed   = 32 << 20 // 只计算文件开头的 32 MB，避免被超大文件拖住
)

// checkFile 对照清单，判断一个脚本是不是新出现的或被修改过。
func (w *watcher) checkFile(path string, check fileCheck) error {
	old, known, err := w.Store.File(path)
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return w.vanished(path, known, check.now)
	}
	if err != nil {
		w.warn(err)
		return nil
	}
	current := store.File{Size: info.Size(), MTime: info.ModTime().UnixNano()}
	if check.trustTime && known && old.Size == current.Size && old.MTime == current.MTime {
		return nil
	}
	if current.Hash, err = fingerprint(path, info); err != nil {
		if !check.baseline && check.attempts < maxAttempts {
			w.pending[path] = check.attempts + 1 // 可能还在写入
			return nil
		}
		w.warn(err)
		current.Hash = "无法读取"
	}
	if err := w.Store.SetFile(path, current); err != nil {
		return err
	}
	if check.baseline || known && old.Hash == current.Hash {
		return nil
	}
	return w.changed(path, current, known, check.now)
}

func (w *watcher) vanished(path string, known bool, now time.Time) error {
	if known {
		return w.Store.DeleteFiles(path)
	}
	return w.report(store.Record{Time: now, Level: store.Weak, Reason: "脚本文件出现后随即消失", Detail: path})
}

func (w *watcher) changed(path string, f store.File, known bool, now time.Time) error {
	inUpload := hostfile.InUpload(path)
	if !inUpload {
		releasing, err := w.releasing(now)
		if err != nil || releasing {
			return err
		}
	}
	found := store.Record{
		Time: now, Level: store.Strong,
		Detail: fmt.Sprintf("%s（%d 字节，SHA-256 %s）", path, f.Size, f.Hash),
	}
	switch {
	case inUpload:
		found.Reason = "上传目录出现脚本"
	case slices.Contains(scriptNames, strings.ToLower(filepath.Base(path))):
		found.Level, found.Reason = store.Weak, "网站配置文件有变化"
	case known:
		found.Reason = "网站脚本被修改"
	default:
		found.Reason = "网站目录出现新的脚本"
	}
	return w.report(found)
}

// fingerprint 计算文件内容的 SHA-256。特殊文件不能打开，否则可能一直等待。
func fingerprint(path string, info fs.FileInfo) (string, error) {
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		return "链接到 " + target, err
	}
	if !info.Mode().IsRegular() {
		return "特殊文件", nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashed)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
