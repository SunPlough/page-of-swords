// Package oscmd 运行系统自带的命令。命令必须写死在代码中，参数不经过命令行解释。
package oscmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const timeout = 60 * time.Second

// ErrNotInstalled 表示系统中没有这个命令。
var ErrNotInstalled = errors.New("系统中没有安装")

// Run 运行命令并返回标准输出。只在系统目录中查找命令，避免运行攻击者放在别处的同名程序。
func Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	path, err := find(name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = environment()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// Windows 的提示可能不是 UTF-8，此时只保留退出状态。
		if reason := strings.TrimSpace(stderr.String()); reason != "" && utf8.ValidString(reason) {
			return "", fmt.Errorf("运行 %s 失败：%w：%s", name, err, reason)
		}
		return "", fmt.Errorf("运行 %s 失败：%w", name, err)
	}
	return stdout.String(), nil
}

func find(name string) (string, error) {
	for _, dir := range systemDirs() {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s：%w", name, ErrNotInstalled)
}
