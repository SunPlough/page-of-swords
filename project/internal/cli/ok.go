package cli

import "fmt"

// markOK 把可疑事件记为正常。
func markOK(configPath string, args []string) error {
	id, err := eventID(args)
	if err != nil {
		return err
	}
	_, s, err := openStore(configPath)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.MarkNormal(id); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "事件 %d 已记为正常，其中的程序启动、连接和端口以后不再提醒。脚本再有变化时仍会提醒。\n", id)
	return nil
}
