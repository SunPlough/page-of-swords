package respond

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/investigate"
	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

func setAutostart(ctx context.Context, item investigate.Autostart, enabled bool) error {
	if item.Kind == investigate.StartCron {
		return setCron(item.Name, item.Entry, enabled)
	}
	verb := "disable"
	if enabled {
		verb = "enable"
	}
	_, err := oscmd.Run(ctx, "", "systemctl", verb, "--", item.Name)
	return err
}

// disabledMark 加在停用的定时任务前面，cron 会把它当作注释。
const disabledMark = "# 已由宝剑侍从停用："

// setCron 注释掉定时任务中的一行，或恢复它。在原文件上修改，以保留所有者和权限。
func setCron(path, line string, enabled bool) error {
	from, to := line, disabledMark+line
	if enabled {
		from, to = to, from
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("修改定时任务失败：%w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("定时任务文件是链接或特殊文件，请人工处理")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("修改定时任务失败：%w", err)
	}
	lines, found := strings.Split(string(data), "\n"), false
	for i, l := range lines {
		if strings.TrimRight(l, "\r") == from {
			lines[i], found = to, true
			break
		}
	}
	if !found {
		return errors.New("定时任务在此之后被改过，没有执行")
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), info.Mode().Perm()); err != nil {
		return fmt.Errorf("修改定时任务失败：%w", err)
	}
	// 有的 cron 只在目录的修改时间变化后才重新读取。
	now := time.Now()
	return os.Chtimes(filepath.Dir(path), now, now)
}
