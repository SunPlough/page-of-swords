package cli

import (
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/monitor"
)

const (
	defaultRelease = 30
	maxRelease     = 24 * 60 // 时间过长等于关闭了文件监控
)

// release 标记网站正在发布新版本，期间不提醒上传目录以外的脚本变化。
func release(configPath string, args []string) error {
	minutes, err := releaseMinutes(args)
	if err != nil {
		return err
	}
	_, s, err := openStore(configPath)
	if err != nil {
		return err
	}
	defer s.Close()
	until := time.Now().Add(time.Duration(minutes) * time.Minute)
	if err := monitor.StartRelease(s, until); err != nil {
		return err
	}
	if minutes == 0 {
		fmt.Fprintln(stdout, "发布已结束，恢复提醒。")
		return nil
	}
	fmt.Fprintf(stdout, "%s 之前不提醒脚本变化，上传目录除外。提前完成时运行 release 0。\n", until.Format(time.TimeOnly))
	return nil
}

func releaseMinutes(args []string) (int, error) {
	if len(args) == 0 {
		return defaultRelease, nil
	}
	minutes, err := strconv.Atoi(args[0])
	if err != nil || len(args) > 1 || minutes < 0 || minutes > maxRelease {
		return 0, errors.New("请写上发布需要的分钟数，最多 1440，写 0 表示已经完成")
	}
	return minutes, nil
}
