//go:build libfrps && !libfrps_dashboard

package main

import "io/fs"

func frpsEmbeddedAssets() fs.FS {
	return nil
}
