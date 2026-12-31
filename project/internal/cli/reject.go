package cli

import "fmt"

// reject 拒绝处置申请，智能体之后不会再为同一对象申请。
func reject(configPath string, id int) error {
	parts, err := loadParts(configPath)
	if err != nil {
		return err
	}
	a, err := parts.Responder.Reject(id, operator())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "已拒绝：%s %s\n", a.KindName(), a.Target())
	return nil
}
