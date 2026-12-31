package investigate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

// recentUnit 之内改动过的系统自带服务也会列出，因为攻击者可能直接修改它们。
const recentUnit = 30 * 24 * time.Hour

// Autostarts 列出已启用的 systemd 服务和定时器，以及 cron 定时任务。
// 系统自带且没有可疑特征的服务不列出，omitted 是它们的数量。
func Autostarts(ctx context.Context) (list []Autostart, omitted int, err error) {
	list, omitted, err = systemdUnits(ctx)
	if errors.Is(err, oscmd.ErrNotInstalled) { // 没有使用 systemd 的系统
		err = nil
	}
	if err != nil {
		return nil, 0, err
	}
	for _, source := range cronSources {
		paths, _ := filepath.Glob(source.pattern)
		for _, path := range paths {
			jobs, err := cronJobs(path, source.hasUser)
			if err != nil {
				return nil, 0, fmt.Errorf("读取定时任务失败：%w", err)
			}
			list = append(list, jobs...)
		}
	}
	return list, omitted, nil
}

func systemdUnits(ctx context.Context) (list []Autostart, omitted int, err error) {
	output, err := oscmd.Run(ctx, "", "systemctl", "list-unit-files", "--type=service,timer", "--state=enabled", "--no-legend", "--no-pager", "--plain")
	if err != nil {
		return nil, 0, err
	}
	var units []string
	for line := range strings.Lines(output) {
		if fields := strings.Fields(line); len(fields) > 0 && !strings.Contains(fields[0], "@.") {
			units = append(units, fields[0])
		}
	}
	if len(units) == 0 {
		return nil, 0, nil
	}
	args := append([]string{"show", "--property=Id,FragmentPath,ExecStart,User,Unit", "--"}, units...)
	if output, err = oscmd.Run(ctx, "", "systemctl", args...); err != nil {
		return nil, 0, err
	}
	for block := range strings.SplitSeq(output, "\n\n") {
		item, packaged := parseUnit(block)
		if item.Name == "" {
			continue
		}
		if packaged && time.Since(item.ModifiedAt) > recentUnit && len(CommandSigns(item.Command)) == 0 {
			omitted++
			continue
		}
		list = append(list, item)
	}
	return list, omitted, nil
}

var execArgv = regexp.MustCompile(`argv\[\]=(.*?) ;`)

// parseUnit 解析 systemctl show 的一段输出。packaged 表示它由软件包安装，不是在本机添加的。
func parseUnit(block string) (item Autostart, packaged bool) {
	item.Kind = StartSystemd
	var path string
	for line := range strings.Lines(block) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "Id":
			item.Name = value
		case "User":
			item.User = value
		case "FragmentPath":
			path = value
		case "ExecStart":
			if m := execArgv.FindStringSubmatch(value); m != nil {
				item.Command = m[1]
			}
		case "Unit": // 定时器没有命令，只记录它触发的服务
			item.Command = "触发 " + value
		}
	}
	item.ID = StartSystemd + ":" + item.Name
	if info, err := os.Stat(path); err == nil {
		item.ModifiedAt = info.ModTime().Truncate(time.Second)
	}
	return item, strings.HasPrefix(path, "/usr/lib/systemd/") || strings.HasPrefix(path, "/lib/systemd/")
}

// cronSources 是定时任务的位置。系统级文件的第六列是用户名，个人的没有。
var cronSources = []struct {
	pattern string
	hasUser bool
}{
	{"/etc/crontab", true},
	{"/etc/cron.d/*", true},
	{"/var/spool/cron/crontabs/*", false}, // Debian、Ubuntu
	{"/var/spool/cron/*", false},          // CentOS、Rocky
}

var cronLine = regexp.MustCompile(`^\s*(@\w+|(?:[\d*,/\-A-Za-z]+\s+){4}[\d*,/\-A-Za-z]+)\s+(.+)$`)

func cronJobs(path string, hasUser bool) ([]Autostart, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []Autostart
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		m := cronLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		user, command := filepath.Base(path), m[2]
		if hasUser {
			user, command, _ = strings.Cut(command, " ")
		}
		list = append(list, Autostart{
			ID: CronID(path, line), Kind: StartCron, Name: path, Command: strings.TrimSpace(command),
			User: user, Entry: line, ModifiedAt: info.ModTime().Truncate(time.Second),
		})
	}
	return list, nil
}

// CronID 用内容而不是行号标识定时任务，文件变化后不会指向别的任务。
func CronID(path, line string) string {
	sum := sha256.Sum256([]byte(line))
	return StartCron + ":" + path + ":" + hex.EncodeToString(sum[:6])
}
