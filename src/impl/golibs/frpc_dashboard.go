//go:build libfrpc && libfrpc_dashboard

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
	frpcDashMu sync.RWMutex
	frpcDashFS fs.FS
)

//export FrpcSetEmbeddedAssets
func FrpcSetEmbeddedAssets(data unsafe.Pointer, length C.size_t) C.int {
	if data == nil || length == 0 {
		frpcDashMu.Lock()
		frpcDashFS = nil
		frpcDashMu.Unlock()
		return 0
	}
	raw := unsafe.Slice((*byte)(data), int(length))
	fsys, err := parseStoreZipFS(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load embedded FRPC dashboard assets: %v\n", err)
		return -1
	}
	frpcDashMu.Lock()
	frpcDashFS = fsys
	frpcDashMu.Unlock()
	return 0
}

func frpcEmbeddedAssets() fs.FS {
	frpcDashMu.RLock()
	defer frpcDashMu.RUnlock()
	return frpcDashFS
}
