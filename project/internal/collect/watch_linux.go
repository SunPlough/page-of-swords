package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/fsnotify/fsnotify"
)

// Watch 监听目录及其所有子目录，把有变化的路径写入 out，直到 ctx 结束。
// 变化太多、系统来不及逐个通知时，写入 root 本身，表示需要重新检查整个目录。
// Linux 要逐个监听子目录，skip 返回 true 的目录及其子目录不监听。
func Watch(ctx context.Context, root string, skip func(dir string) bool, out chan<- string) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("监听 %s 失败：%w", root, err)
	}
	defer w.Close()
	if err := addTree(w, root, skip); err != nil {
		return fmt.Errorf("监听 %s 失败：%w", root, err)
	}
	for {
		path := root
		select {
		case <-ctx.Done():
			return nil
		case err := <-w.Errors:
			if !errors.Is(err, fsnotify.ErrEventOverflow) {
				return fmt.Errorf("监听 %s 失败：%w", root, err)
			}
		case e := <-w.Events:
			if e.Op == fsnotify.Chmod {
				continue
			}
			path = e.Name
			if e.Has(fsnotify.Create) {
				// 先监听新目录再通知，这样通知后的检查不会漏掉其中的文件。
				if err := addTree(w, path, skip); err != nil {
					return fmt.Errorf("监听 %s 失败：%w", path, err)
				}
			}
		}
		select {
		case out <- path:
		case <-ctx.Done():
			return nil
		}
	}
}

// addTree 监听一个目录及其子目录。path 是文件时不做任何事。
func addTree(w *fsnotify.Watcher, path string, skip func(dir string) bool) error {
	return filepath.WalkDir(path, func(p string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // 刚刚被删除
		}
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		if skip(p) {
			return fs.SkipDir
		}
		if err := w.Add(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}
