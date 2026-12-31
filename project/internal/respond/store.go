package respond

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

// store 保存处置记录，每次处置一个文件。
type store struct {
	dir string
}

func (s store) path(id int) string {
	return filepath.Join(s.dir, fmt.Sprintf("%04d.json", id))
}

// list 返回全部处置，按编号从小到大排列。
func (s store) list() ([]Action, error) {
	paths, err := filepath.Glob(filepath.Join(s.dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var list []Action
	for _, path := range paths {
		a, err := read(path)
		if err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	slices.SortFunc(list, func(a, b Action) int { return a.ID - b.ID })
	return list, nil
}

func (s store) load(id int) (Action, error) {
	a, err := read(s.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return Action{}, fmt.Errorf("没有编号为 %d 的处置", id)
	}
	return a, err
}

func read(path string) (Action, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Action{}, fmt.Errorf("读取处置记录失败：%w", err)
	}
	var a Action
	if err := json.Unmarshal(data, &a); err != nil {
		return Action{}, fmt.Errorf("处置记录 %s 已损坏：%w", path, err)
	}
	return a, nil
}

// create 分配编号并保存新的处置。
func (s store) create(a Action) (Action, error) {
	list, err := s.list()
	if err != nil {
		return Action{}, err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return Action{}, fmt.Errorf("保存处置记录失败：%w", err)
	}
	a.ID = 1
	if len(list) > 0 {
		a.ID = list[len(list)-1].ID + 1
	}
	for ; ; a.ID++ {
		if saved, err := s.claim(a); saved || err != nil {
			return a, err
		}
	}
}

// claim 占用编号后保存。check 命令和常驻程序可能同时申请，不能互相覆盖。
func (s store) claim(a Action) (saved bool, err error) {
	lock := s.path(a.ID) + ".new"
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("保存处置记录失败：%w", err)
	}
	defer os.Remove(lock)
	f.Close()
	if _, err := os.Stat(s.path(a.ID)); err == nil {
		return false, nil
	}
	return true, s.save(a)
}

// save 先写临时文件再改名，避免中途断电留下半份记录。
func (s store) save(a Action) error {
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return fmt.Errorf("保存处置记录失败：%w", err)
	}
	temp := s.path(a.ID) + ".tmp"
	if err := os.WriteFile(temp, data, 0o600); err != nil {
		return fmt.Errorf("保存处置记录失败：%w", err)
	}
	if err := os.Rename(temp, s.path(a.ID)); err != nil {
		return fmt.Errorf("保存处置记录失败：%w", err)
	}
	return nil
}
