//go:build libfrpc && !libfrpc_dashboard

package main

import "io/fs"

func frpcEmbeddedAssets() fs.FS {
	return nil
}
