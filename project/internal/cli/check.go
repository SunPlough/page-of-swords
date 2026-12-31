package cli

import (
	"context"
	"errors"
	"fmt"
)

// check 立即检查一次。
func check(configPath string) error {
	parts, err := loadParts(configPath)
	if err != nil {
		return err
	}
	a, err := parts.Agent()
	if err != nil {
		return err
	}
	ctx, stop := interruptible()
	defer stop()
	parts.Expire(ctx)
	summary, err := a.Inspect(ctx, "维护者手动检查")
	if errors.Is(err, context.Canceled) {
		return errors.New("已取消")
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\n%s\n", summary)
	return nil
}
