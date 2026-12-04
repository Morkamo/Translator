package main

import (
	"fmt"
	"io"
	"os"
	"sync"
)

type boundedLog struct {
	mu          sync.Mutex
	path        string
	file        *os.File
	size, limit int64
}

func openBoundedLog(path string, limit int64) (*boundedLog, error) {
	if limit < 1 {
		return nil, fmt.Errorf("invalid log limit")
	}
	for _, name := range []string{path, path + ".1", path + ".2"} {
		f, e := os.Open(name)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return nil, e
		}
		s, e := f.Stat()
		if e != nil {
			f.Close()
			return nil, e
		}
		if s.Size() > limit {
			if _, e = f.Seek(-limit, io.SeekEnd); e != nil {
				f.Close()
				return nil, e
			}
			tail, e := io.ReadAll(io.LimitReader(f, limit))
			f.Close()
			if e != nil {
				return nil, e
			}
			if e = os.WriteFile(name, tail, 0600); e != nil {
				return nil, e
			}
		} else {
			f.Close()
		}
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return nil, e
	}
	s, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	return &boundedLog{path: path, file: f, size: s.Size(), limit: limit}, nil
}
func (w *boundedLog) Close() error { w.mu.Lock(); defer w.mu.Unlock(); return w.file.Close() }
func (w *boundedLog) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.size+int64(len(p)) > w.limit {
		if e := w.file.Close(); e != nil {
			return 0, e
		}
		_ = os.Remove(w.path + ".2")
		_ = os.Rename(w.path+".1", w.path+".2")
		_ = os.Rename(w.path, w.path+".1")
		f, e := os.OpenFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if e != nil {
			return 0, e
		}
		w.file = f
		w.size = 0
	}
	original := len(p)
	if int64(len(p)) > w.limit {
		p = p[len(p)-int(w.limit):]
	}
	n, e := w.file.Write(p)
	w.size += int64(n)
	if e != nil {
		return n, e
	}
	return original, nil
}
