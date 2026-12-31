package cli

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/SunPlough/page-of-swords/project/internal/config"
	"github.com/SunPlough/page-of-swords/project/internal/console"
	"github.com/SunPlough/page-of-swords/project/internal/service"
)

// run 启动主控智能体的循环和控制台。没有配置文件时使用默认配置，由维护者在控制台中填写。
func run(configPath string) error {
	cfg, err := config.Load(configPath)
	if errors.Is(err, fs.ErrNotExist) {
		cfg, err = config.Default(), nil
	}
	if err != nil {
		return err
	}
	if cfg.Console.Port == 0 && cfg.LLM.APIKey == "" {
		return errors.New("没有填写 llm.api_key，控制台也已关闭，没有可以运行的内容")
	}
	svc, err := service.New(cfg, configPath, newLogger())
	if err != nil {
		return err
	}
	ctx, stop := interruptible()
	defer stop()
	fmt.Fprintf(stdout, "主控智能体已启动，每 %d 分钟检查一次，按 Ctrl+C 停止。\n", cfg.Agent.IntervalMinutes)
	if cfg.Console.Port != 0 {
		url, err := console.Start(ctx, svc, cfg.Console.Port)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "控制台：%s\n这个地址可以控制智能体，不要发给别人。\n", url)
	}
	svc.Run(ctx) // 常驻监控由 monitor 命令单独运行，报警还没有接到这里
	fmt.Fprintln(stdout, "主控智能体已停止。")
	return nil
}
