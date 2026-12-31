package investigate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/hostfile"
)

// maxEntries 限制一次读取的数量，会话和缓存目录中可能有上百万个文件。
const maxEntries = 5000

// Entry 是目录中的一项。
type Entry struct {
	Name       string    `json:"name"`
	Dir        bool      `json:"dir,omitempty"`
	Link       bool      `json:"link,omitempty"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
	CreatedAt  time.Time `json:"created_at,omitzero"`
}

// ListDir 列出本机任意一个目录中的内容，最近出现的排在前面。不进入子目录，more 表示没有读完。
func ListDir(path string) (list []Entry, more bool, err error) {
	if err := hostfile.Check(path); err != nil {
		return nil, false, err
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, false, fmt.Errorf("打开目录失败：%w", err)
	}
	defer dir.Close()
	entries, err := dir.ReadDir(maxEntries)
	if err != nil && len(entries) == 0 && !errors.Is(err, io.EOF) {
		return nil, false, fmt.Errorf("读取目录失败：%w", err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil { // 刚刚被删除
			continue
		}
		list = append(list, Entry{
			Name: entry.Name(), Dir: entry.IsDir(), Link: info.Mode()&os.ModeSymlink != 0, Size: info.Size(),
			ModifiedAt: info.ModTime().Truncate(time.Second), CreatedAt: createdAt(dir, info),
		})
	}
	slices.SortStableFunc(list, func(a, b Entry) int { return b.appeared().Compare(a.appeared()) })
	return list, len(entries) == maxEntries, nil
}

// appeared 是文件出现的时间，系统不支持时用修改时间代替。
func (e Entry) appeared() time.Time {
	if e.CreatedAt.IsZero() {
		return e.ModifiedAt
	}
	return e.CreatedAt
}
