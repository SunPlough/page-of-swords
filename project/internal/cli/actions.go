package cli

import (
	"fmt"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/respond"
)

// listActions 列出处置申请和执行结果。
func listActions(configPath string) error {
	parts, err := loadParts(configPath)
	if err != nil {
		return err
	}
	list, err := parts.Responder.Actions()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "还没有处置申请。")
	}
	for _, a := range list {
		by := ""
		if a.DecidedBy != "" {
			by = "（" + a.DecidedBy + "）"
		}
		fmt.Fprintf(stdout, "%d  %s%s  %s  %s\n", a.ID, a.StatusName(), by, a.KindName(), a.Target())
		if a.Result != "" {
			fmt.Fprintf(stdout, "   结果：%s\n", a.Result)
		}
	}
	return nil
}

// describe 说明一次处置要做什么、为什么、有什么影响，供维护者确认。
func describe(a respond.Action) string {
	var b strings.Builder
	fmt.Fprintf(&b, "处置申请 %d：%s\n\n对象：%s\n", a.ID, a.KindName(), a.Target())
	for _, line := range a.Details() {
		fmt.Fprintln(&b, line)
	}
	fmt.Fprintf(&b, "影响：%s\n", a.Impact())
	if a.CanUndo() {
		fmt.Fprintf(&b, "撤销：可以，运行 undo %d\n", a.ID)
	} else {
		b.WriteString("撤销：不可以\n")
	}
	fmt.Fprintf(&b, "理由（由模型给出，请先核实）：%s\n核实结果：%s\n", a.Reason, a.Evidence)
	return b.String()
}
