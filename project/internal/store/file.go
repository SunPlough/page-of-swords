package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
)

// File 是清单中一个文件的状态，用来判断它有没有变化。
type File struct {
	Size  int64
	MTime int64
	Hash  string
}

// File 查询清单中的文件，ok 表示清单中有它。
func (s *Store) File(path string) (f File, ok bool, err error) {
	err = s.db.QueryRow(`select size, mtime, hash from files where path = ?`, path).Scan(&f.Size, &f.MTime, &f.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return File{}, false, nil
	}
	return f, err == nil, err
}

// SetFile 更新清单中的文件。
func (s *Store) SetFile(path string, f File) error {
	_, err := s.db.Exec(`insert or replace into files values (?, ?, ?, ?)`, path, f.Size, f.MTime, f.Hash)
	return err
}

// DeleteFiles 从清单中移除文件。path 是目录时，移除其中的所有文件。
func (s *Store) DeleteFiles(path string) error {
	first, last := inside(path)
	_, err := s.db.Exec(`delete from files where path = ? or path > ? and path < ?`, path, first, last)
	return err
}

// inside 返回目录中所有路径的上下界。这样查询能用上主键索引，不必逐行比较。
func inside(dir string) (first, last string) {
	const separator = string(filepath.Separator)
	dir = strings.TrimSuffix(dir, separator)
	return dir + separator, dir + string(rune(filepath.Separator+1))
}

// FilePaths 返回清单中位于 dir 目录的所有文件。
func (s *Store) FilePaths(dir string) ([]string, error) {
	first, last := inside(dir)
	rows, err := s.db.Query(`select path from files where path > ? and path < ?`, first, last)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var paths []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, rows.Err()
}
