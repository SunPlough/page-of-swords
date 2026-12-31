package respond

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/SunPlough/page-of-swords/project/internal/investigate"
	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

func setAutostart(ctx context.Context, item investigate.Autostart, enabled bool) error {
	switch item.Kind {
	case investigate.StartTask:
		state := "/disable"
		if enabled {
			state = "/enable"
		}
		_, err := oscmd.Run(ctx, "", "schtasks.exe", "/change", "/tn", item.Name, state)
		return err
	case investigate.StartService:
		mode := "disabled"
		if enabled {
			mode = map[string]string{"Auto": "auto", "Manual": "demand"}[item.Entry]
		}
		_, err := oscmd.Run(ctx, "", "sc.exe", "config", item.Name, "start=", mode)
		return err
	case investigate.StartRun:
		return setRunKey(item, enabled)
	}
	return fmt.Errorf("不支持的自启动项 %q", item.Kind)
}

// setRunKey 删除或写回注册表启动项。命令保存在处置记录中，可以原样恢复。
func setRunKey(item investigate.Autostart, enabled bool) error {
	key, err := investigate.OpenRunKey(item.Name, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("修改注册表失败：%w", err)
	}
	defer key.Close()
	if enabled {
		write := key.SetStringValue
		if strings.Contains(item.Command, "%") { // 含有环境变量
			write = key.SetExpandStringValue
		}
		err = write(item.Entry, item.Command)
	} else {
		err = key.DeleteValue(item.Entry)
	}
	if err != nil {
		return fmt.Errorf("修改注册表失败：%w", err)
	}
	return nil
}
