//go:build libfrps && libfrps_dashboard

package main

// #include <stddef.h>
import "C"
import (
	"fmt"
	"io/fs"
	"os"
	"sync"
	"unsafe"
)

var (
	frpsDashMu sync.RWMutex
	frpsDashFS fs.FS
)

//export FrpsSetEmbeddedAssets
func FrpsSetEmbeddedAssets(data unsafe.Pointer, length C.size_t) C.int {
	if data == nil || length == 0 {
		frpsDashMu.Lock()
		frpsDashFS = nil
		frpsDashMu.Unlock()
		return 0
	}
	raw := unsafe.Slice((*byte)(data), int(length))
	fsys, err := parseStoreZipFS(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load embedded FRPS dashboard assets: %v\n", err)
		return -1
	}
	frpsDashMu.Lock()
	frpsDashFS = fsys
	frpsDashMu.Unlock()
	return 0
}

func frpsEmbeddedAssets() fs.FS {
	frpsDashMu.RLock()
	defer frpsDashMu.RUnlock()
	return frpsDashFS
}
