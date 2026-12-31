package cli

import (
	"context"
	"fmt"
)

// undo 撤销已执行的处置。
func undo(configPath string, id int) error {
	parts, err := loadParts(configPath)
	if err != nil {
		return err
	}
	a, err := parts.Responder.Undo(context.Background(), id, operator())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "已撤销：%s\n", a.Result)
	return nil
}
