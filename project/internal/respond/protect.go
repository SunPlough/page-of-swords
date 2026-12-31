package respond

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/hostfile"
	"github.com/SunPlough/page-of-swords/project/internal/investigate"
	"github.com/SunPlough/page-of-swords/project/internal/monitor"
)

// runnable 是双击或由系统组件就能运行的脚本。
var runnable = []string{".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh", ".py", ".pl", ".php"}

// checkQuarantine 拒绝隔离系统文件和宝剑侍从自己的文件。
//
// 恶意程序常藏在系统目录中，所以不能整个目录都拒绝：来历不明的程序和脚本可以隔离，
// 其余的例如账号文件、系统设置和引导文件，移走后可能无法登录或开机。
func (r *Responder) checkQuarantine(ctx context.Context, path string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("确认程序位置失败：%w", err)
	}
	if within(resolve(exe), path) || within(resolve(filepath.Dir(r.quarantineDir)), path) {
		return errors.New("这是宝剑侍从自己的文件，不能隔离")
	}
	if hostfile.InSite(r.SiteDirs, path) || !inSystemDir(path) {
		return nil
	}
	f, err := investigate.InspectFile(ctx, r.SiteDirs, path)
	if err != nil {
		return err
	}
	if !f.Program && !slices.Contains(runnable, strings.ToLower(filepath.Ext(path))) {
		return errors.New("这是系统目录中的数据或设置文件，移走后系统可能无法使用，请人工处理")
	}
	if f.Origin.Status != investigate.OriginNone {
		return fmt.Errorf("这是系统目录中的文件，来源%s：%s，不能隔离", f.Origin.Status, f.Origin.Detail)
	}
	return nil
}

func inSystemDir(path string) bool {
	in := func(dir string) bool { return within(dir, path) }
	system, except := systemDirs()
	return slices.ContainsFunc(system, in) && !slices.ContainsFunc(except, in)
}

func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(rel)
}

// runningPIDs 返回正在运行这个文件的进程。
func runningPIDs(path string) ([]int, error) {
	list, err := monitor.Processes()
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, p := range list {
		if strings.EqualFold(p.Path, path) {
			pids = append(pids, p.PID)
		}
	}
	return pids, nil
}

func joinPIDs(pids []int) string {
	return strings.Trim(strings.Join(strings.Fields(fmt.Sprint(pids)), "、"), "[]")
}
