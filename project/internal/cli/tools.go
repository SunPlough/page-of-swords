package cli

import (
	"fmt"

	"github.com/SunPlough/page-of-swords/project/internal/tools"
)

// listTools 列出智能体可以使用的工具。
func listTools() error {
	for _, t := range tools.New(tools.Deps{}) {
		fmt.Fprintf(stdout, "[%s] %s\n    %s\n", t.Kind, t.Name, t.Description)
	}
	return nil
}
