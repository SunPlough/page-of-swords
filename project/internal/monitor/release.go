package monitor

import (
	"strconv"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/store"
)

// releaseState 记录发布期的结束时间，由 release 命令写入。
const releaseState = "release_until"

// StartRelease 标记网站正在发布，在 until 之前不提醒上传目录以外的脚本变化。
func StartRelease(s *store.Store, until time.Time) error {
	return s.SetState(releaseState, strconv.FormatInt(until.Unix(), 10))
}

func (w *watcher) releasing(now time.Time) (bool, error) { return Releasing(w.Store, now) }

// Releasing 判断网站是否正在发布。
func Releasing(s *store.Store, now time.Time) (bool, error) {
	saved, err := s.State(releaseState)
	if err != nil || saved == "" {
		return false, err
	}
	until, err := strconv.ParseInt(saved, 10, 64)
	return now.Unix() < until, err
}
