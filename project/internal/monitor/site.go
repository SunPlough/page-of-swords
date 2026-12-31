package monitor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/collect"
)

// watchedSite 是正在监听的网站目录。
type watchedSite struct {
	target string // 网站目录实际指向的位置
	stop   context.CancelFunc
}

// watchSites 监听网站目录。网站目录常是指向当前版本的链接，发布后会改为指向新目录，因此需要定期调用。
func (w *watcher) watchSites(ctx context.Context, changes chan<- string) error {
	for _, dir := range w.SiteDirs {
		target, err := filepath.EvalSymlinks(dir)
		if err != nil {
			w.warn(fmt.Errorf("打开网站目录失败：%w", err))
			continue
		}
		site := w.sites[dir]
		if site != nil && site.target == target {
			continue
		}
		if site != nil {
			site.stop()
		}
		siteCtx, stop := context.WithCancel(ctx)
		site = &watchedSite{target, stop}
		w.sites[dir] = site
		go func() {
			if err := collect.Watch(siteCtx, dir, w.ignored, changes); err != nil {
				select {
				case w.failures <- siteFailure{dir, site, err}:
				case <-ctx.Done():
				}
			}
		}()
		if err := w.compareSite(dir, time.Now()); err != nil {
			return err
		}
	}
	return nil
}

// siteFailure 表示监听中断，下一分钟会重新监听。
type siteFailure struct {
	dir  string
	site *watchedSite
	err  error
}

func (w *watcher) siteFailed(f siteFailure) {
	w.warn(f.err)
	if w.sites[f.dir] == f.site {
		delete(w.sites, f.dir)
	}
}

// compareSite 把网站目录与上次的清单比对，找出没有监听时发生的变化。第一次只建立清单。
func (w *watcher) compareSite(dir string, now time.Time) error {
	state := "site:" + dir
	saved, err := w.Store.State(state)
	if err != nil {
		return err
	}
	check := fileCheck{now: now, trustTime: true, baseline: saved == ""}
	if err := w.checkTree(dir, check); err != nil {
		return err
	}
	if check.baseline {
		return w.Store.SetState(state, "ok")
	}
	paths, err := w.Store.FilePaths(dir)
	if err != nil {
		return err
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			if err := w.Store.DeleteFiles(path); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *watcher) ignored(dir string) bool {
	return slices.ContainsFunc(w.IgnoreDirs, func(d string) bool { return within(d, dir) })
}

// within 判断 path 是否为 dir 本身或在它里面。
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// checkPending 检查有变化的路径。每秒调用一次，让连续写入的文件只检查一次。
func (w *watcher) checkPending(now time.Time) error {
	paths := w.pending
	w.pending = map[string]int{}
	for path, attempts := range paths {
		if w.ignored(path) {
			continue
		}
		if slices.Contains(w.SiteDirs, path) {
			if err := w.compareSite(path, now); err != nil {
				return err
			}
			continue
		}
		info, err := os.Lstat(path)
		switch {
		case err == nil && info.IsDir():
			err = w.checkTree(path, fileCheck{now: now})
		case isScript(filepath.Base(path)):
			err = w.checkFile(path, fileCheck{now: now, attempts: attempts})
		case errors.Is(err, fs.ErrNotExist):
			err = w.Store.DeleteFiles(path) // 可能是整个目录被删除
		default:
			err = nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// checkTree 检查目录中的所有脚本。
func (w *watcher) checkTree(dir string, check fileCheck) error {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		w.warn(err)
		return nil
	}
	return filepath.WalkDir(root, func(p string, entry fs.DirEntry, err error) error {
		path := filepath.Join(dir, strings.TrimPrefix(p, root)) // 始终使用配置中的路径，切换版本后仍能对应
		if err != nil {
			w.warn(err)
			return nil
		}
		if entry.IsDir() {
			if w.ignored(path) {
				return fs.SkipDir
			}
			return nil
		}
		if !isScript(entry.Name()) {
			return nil
		}
		return w.checkFile(path, check)
	})
}

type fileCheck struct {
	now       time.Time
	baseline  bool // 只建立清单，不判断
	trustTime bool // 大小和修改时间不变就视为没有变化，不读取内容
	attempts  int
}
