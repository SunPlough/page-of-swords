package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/llm"
)

const askPrompt = "你是宝剑侍从，协助小型网站的维护者做服务器安全运维。用简洁的中文回答。" +
	"你现在看不到这台服务器的任何信息，也不能执行任何操作，不要声称自己检查过或处理过什么。"

// ask 向大模型提一个问题并显示回答。
func ask(configPath, question string) error {
	if strings.TrimSpace(question) == "" {
		return errors.New("请在 ask 后面写上问题")
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	client, err := llm.New(cfg.LLM)
	if err != nil {
		return err
	}

	ctx, stop := interruptible()
	defer stop()
	reply, err := client.Chat(ctx, []llm.Message{
		{Role: llm.RoleSystem, Content: askPrompt},
		{Role: llm.RoleUser, Content: question},
	}, nil)
	if errors.Is(err, context.Canceled) {
		return errors.New("已取消")
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, reply.Message.Content)
	fmt.Fprintf(os.Stderr, "\n用量：输入 %d token，输出 %d token\n", reply.PromptTokens, reply.CompletionTokens)
	return nil
}
