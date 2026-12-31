package cli

import (
	"fmt"

	"github.com/SunPlough/page-of-swords/project/internal/config"
	"github.com/SunPlough/page-of-swords/project/internal/monitor"
	"github.com/SunPlough/page-of-swords/project/internal/store"
)

// watch 启动常驻监控，不需要大模型。
func watch(configPath string) error {
	cfg, s, err := openStore(configPath)
	if err != nil {
		return err
	}
	defer s.Close()
	ctx, stop := interruptible()
	defer stop()
	logger := newLogger()
	err = monitor.Watch(ctx, monitor.Options{
		Store:        s,
		SiteDirs:     cfg.Agent.SiteDirs,
		IgnoreDirs:   cfg.Monitor.IgnoreDirs,
		WebProcesses: cfg.Monitor.WebProcesses,
		LearningDays: cfg.Monitor.LearningDays,
		Print:        func(line string) { logger.Print(line) },
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "监控已停止。")
	return nil
}

// openStore 打开监控的数据库。
func openStore(configPath string) (config.Config, *store.Store, error) {
	parts, err := loadParts(configPath) // 会检查数据目录的位置：数据库含有命令行，不能放在网站目录中
	if err != nil {
		return config.Config{}, nil, err
	}
	s, err := parts.OpenStore()
	return parts.Config, s, err
}
