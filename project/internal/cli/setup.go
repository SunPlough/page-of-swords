package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"os/user"

	"github.com/SunPlough/page-of-swords/project/internal/config"
	"github.com/SunPlough/page-of-swords/project/internal/service"
)

func loadConfig(path string) (config.Config, error) {
	cfg, err := config.Load(path)
	if errors.Is(err, fs.ErrNotExist) {
		return cfg, fmt.Errorf("找不到配置文件 %s，请运行 page-of-swords run，在控制台中填写设置", path)
	}
	return cfg, err
}

// loadParts 按配置文件组装组件。
func loadParts(configPath string) (*service.Parts, error) {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return nil, err
	}
	return service.Build(cfg, newLogger())
}

func newLogger() *log.Logger { return log.New(stdout, "", log.LstdFlags) }

// interruptible 返回按 Ctrl+C 时会取消的 context。
func interruptible() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

// operator 返回当前登录的用户，用来记录是谁确认了处置。
func operator() string {
	u, err := user.Current()
	if err != nil {
		return "未知用户"
	}
	return u.Username
}
