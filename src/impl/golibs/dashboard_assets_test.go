//go:build libfrpc_dashboard || libfrps_dashboard

package main

import (
	"archive/zip"
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"testing"
)

func buildTestZip(t *testing.T, method uint16, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		fh := &zip.FileHeader{Name: name, Method: method}
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatalf("create zip header %s: %v", name, err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip writer: %v", err)
	}
	return buf.Bytes()
}

func TestParseStoreZipFSServesSeekableFiles(t *testing.T) {
	raw := buildTestZip(t, zip.Store, map[string]string{
		"index.html":    "<html><title>FRPS-TEST</title></html>",
		"assets/app.js": "console.log('ok');",
	})
	fsys, err := parseStoreZipFS(raw)
	if err != nil {
		t.Fatalf("parseStoreZipFS failed: %v", err)
	}
	if fsys == nil {
		t.Fatal("expected non-nil fs.FS")
	}

	// Verify Seek works on opened regular files.
	f, err := fsys.Open("index.html")
	if err != nil {
		t.Fatalf("open index.html: %v", err)
	}
	defer f.Close()
	seeker, ok := f.(io.Seeker)
	if !ok {
		t.Fatal("expected file to implement io.Seeker")
	}
	if _, err := seeker.Seek(6, io.SeekStart); err != nil {
		t.Fatalf("seek failed: %v", err)
	}
	rest, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read after seek: %v", err)
	}
	if string(rest) != "<title>FRPS-TEST</title></html>" {
		t.Fatalf("unexpected content after seek: %q", string(rest))
	}

	// Verify directory listing works.
	entries, err := fs.ReadDir(fsys, "assets")
	if err != nil {
		t.Fatalf("readdir assets: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "app.js" {
		t.Fatalf("unexpected assets entries: %+v", entries)
	}

	// Verify http.FileServer + Range header works cleanly.
	handler := http.FileServer(http.FS(fsys))
	req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	req.Header.Set("Range", "bytes=0-6")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content, got %d (%q)", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != "console" {
		t.Fatalf("unexpected range body: %q", rec.Body.String())
	}
}

func TestParseStoreZipFSRejectsDeflate(t *testing.T) {
	raw := buildTestZip(t, zip.Deflate, map[string]string{
		"index.html": "compressed",
	})
	if _, err := parseStoreZipFS(raw); err == nil {
		t.Fatal("expected error for deflated zip entry")
	}
}
