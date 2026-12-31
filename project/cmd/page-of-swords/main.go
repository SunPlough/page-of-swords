// Command page-of-swords 是宝剑侍从的程序入口。
package main

import (
	"fmt"
	"os"

	"github.com/SunPlough/page-of-swords/project/internal/cli"
)

func main() {
	if err := cli.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "错误："+err.Error())
		os.Exit(1)
	}
}
