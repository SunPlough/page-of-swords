package respond

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/hostfile"
)

// maxQuarantineSize 避免占满磁盘。恶意程序常填充到几十上百 MB 来躲过杀毒软件，所以不能太小。
const maxQuarantineSize = 512 << 20

func (r *Responder) prepareQuarantine(ctx context.Context, path string) (Action, error) {
	root, rel, err := hostfile.Open(r.SiteDirs, path)
	if err != nil {
		return Action{}, err
	}
	defer root.Close()
	if err := r.checkQuarantine(ctx, path); err != nil {
		return Action{}, err
	}
	target, err := inspect(root, rel, io.Discard)
	if err != nil {
		return Action{}, err
	}
	target.Running, err = runningPIDs(target.Path)
	return Action{File: &target}, err
}

// quarantine 把文件复制到隔离区，再删除原文件。隔离区可能在另一个磁盘上，所以不能直接改名。
func (r *Responder) quarantine(_ context.Context, a *Action) (string, error) {
	root, rel, err := hostfile.Open(r.SiteDirs, a.File.Path)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if pids, err := runningPIDs(a.File.Path); err != nil {
		return "", err
	} else if len(pids) > 0 {
		return "", fmt.Errorf("程序正在运行（PID %s），请先结束进程", joinPIDs(pids))
	}
	if err := os.MkdirAll(r.quarantineDir, 0o700); err != nil {
		return "", fmt.Errorf("创建隔离区失败：%w", err)
	}
	stored := r.quarantinePath(a.ID)
	out, err := os.OpenFile(stored, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("写入隔离区失败：%w", err)
	}
	now, err := inspect(root, rel, out)
	err = errors.Join(err, out.Sync(), out.Close())
	if err == nil && now.SHA256 != a.File.SHA256 {
		err = errors.New("文件在申请之后被改过，没有执行，请重新检查")
	}
	if err == nil {
		if err = root.Remove(rel); errors.Is(err, os.ErrPermission) {
			err = fmt.Errorf("没有权限移走，或文件正在被程序使用：%w", err)
		}
	}
	if err != nil {
		os.Remove(stored) // 原文件还在，清掉不完整的副本
		return "", fmt.Errorf("隔离失败：%w", err)
	}
	return "已移到 " + stored, nil
}

// restore 把隔离的文件放回原处。原处已有同名文件时不覆盖。
func (r *Responder) restore(_ context.Context, a Action) (string, error) {
	root, rel, err := hostfile.Open(r.SiteDirs, a.File.Path)
	if err != nil {
		return "", err
	}
	defer root.Close()
	in, err := os.Open(r.quarantinePath(a.ID))
	if err != nil {
		return "", fmt.Errorf("读取隔离区失败：%w", err)
	}
	defer in.Close()
	out, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, a.File.Mode.Perm())
	if err != nil {
		return "", fmt.Errorf("恢复失败：%w", err)
	}
	_, err = io.Copy(out, in)
	if err := errors.Join(err, out.Close()); err != nil {
		root.Remove(rel)
		return "", fmt.Errorf("恢复失败：%w", err)
	}
	return "已恢复到 " + a.File.Path, nil
}

func (r *Responder) quarantinePath(id int) string {
	return filepath.Join(r.quarantineDir, fmt.Sprintf("%04d.quarantined", id))
}

// inspect 读取文件信息，并把内容写入 w。
func inspect(root *os.Root, rel string, w io.Writer) (FileTarget, error) {
	info, err := root.Lstat(rel)
	if err != nil {
		return FileTarget{}, fmt.Errorf("读取文件失败：%w", err)
	}
	if !info.Mode().IsRegular() {
		return FileTarget{}, errors.New("只能隔离普通文件，不能是目录或链接")
	}
	if info.Size() > maxQuarantineSize {
		return FileTarget{}, fmt.Errorf("文件超过 %d MB，请人工处理", maxQuarantineSize>>20)
	}
	f, err := root.Open(rel)
	if err != nil {
		return FileTarget{}, fmt.Errorf("读取文件失败：%w", err)
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(hash, w), io.LimitReader(f, maxQuarantineSize+1)); err != nil {
		return FileTarget{}, fmt.Errorf("读取文件失败：%w", err)
	}
	return FileTarget{
		Path:       filepath.Join(root.Name(), rel),
		Size:       info.Size(),
		SHA256:     hex.EncodeToString(hash.Sum(nil)),
		Mode:       info.Mode(),
		ModifiedAt: info.ModTime().Truncate(time.Second),
	}, nil
}
