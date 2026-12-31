package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/respond"
)

// approve 展示处置申请，维护者输入 yes 后执行。
func approve(configPath string, id int) error {
	parts, err := loadParts(configPath)
	if err != nil {
		return err
	}
	a, err := parts.Responder.Action(id)
	if err != nil {
		return err
	}
	if a.Status != respond.StatusPending {
		return fmt.Errorf("处置 %d %s，不需要确认", id, a.StatusName())
	}
	fmt.Fprintf(stdout, "%s\n确认执行请输入 yes：", describe(a))
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(answer) != "yes" {
		return errors.New("没有确认，未执行")
	}
	a, err = parts.Responder.Approve(context.Background(), id, operator())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "已执行：%s\n", a.Result)
	return nil
}
