// Package alert 保存报警记录。
package alert

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Alert 是一条报警。
type Alert struct {
	Time   time.Time `json:"time"`
	Level  string    `json:"level"`
	Title  string    `json:"title"`
	Detail string    `json:"detail"`
}

// Log 是报警记录文件，每行一条 JSON。
type Log struct {
	path string
}

// NewLog 返回 dataDir 中的报警记录。
func NewLog(dataDir string) *Log {
	return &Log{path: filepath.Join(dataDir, "alerts.jsonl")}
}

// Add 追加一条报警。
func (l *Log) Add(a Alert) error {
	line, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("保存报警失败：%w", err)
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return fmt.Errorf("保存报警失败：%w", err)
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("保存报警失败：%w", err)
	}
	_, err = f.Write(append(line, '\n'))
	if err := errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("保存报警失败：%w", err)
	}
	return nil
}

// Recent 返回最近的 n 条报警，最新的在最后。
func (l *Log) Recent(n int) ([]Alert, error) {
	data, err := os.ReadFile(l.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取报警记录失败：%w", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var list []Alert
	for _, line := range lines[max(0, len(lines)-n):] {
		var a Alert
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			return nil, fmt.Errorf("报警记录 %s 已损坏：%w", l.path, err)
		}
		list = append(list, a)
	}
	return list, nil
}
