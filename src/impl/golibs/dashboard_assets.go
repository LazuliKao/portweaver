//go:build libfrpc_dashboard || libfrps_dashboard

package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"io/fs"
)

// zipStoreFS serves Store-mode ZIP entries directly from an immutable backing
// slice (such as Zig @embedFile .rodata) using io.SectionReader so HTTP file
// serving supports Seek/Range without copying or decompressing payloads.
type zipStoreFS struct {
	data   []byte
	reader *zip.Reader
	files  map[string]*zip.File
}

type zipStoreFile struct {
	*io.SectionReader
	file *zip.File
}

func (f *zipStoreFile) Stat() (fs.FileInfo, error) {
	return f.file.FileInfo(), nil
}

func (f *zipStoreFile) Close() error {
	return nil
}

func parseStoreZipFS(data []byte) (fs.FS, error) {
	if len(data) == 0 {
		return nil, nil
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("open embedded dashboard archive: %w", err)
	}
	files := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Method != zip.Store {
			return nil, fmt.Errorf("embedded dashboard entry %q must use ZIP_STORED (got method %d)", f.Name, f.Method)
		}
		files[f.Name] = f
	}
	return &zipStoreFS{
		data:   data,
		reader: zr,
		files:  files,
	}, nil
}

func (z *zipStoreFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if f, ok := z.files[name]; ok {
		offset, err := f.DataOffset()
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		sr := io.NewSectionReader(bytes.NewReader(z.data), offset, int64(f.UncompressedSize64))
		return &zipStoreFile{SectionReader: sr, file: f}, nil
	}
	return z.reader.Open(name)
}
