package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func run(dir, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func main() {
	goBin := os.Getenv("PORTWEAVER_GO")
	if goBin == "" {
		goBin = "go"
	}

	if err := run(".", goBin, "mod", "download", "github.com/fatedier/frp"); err != nil {
		fmt.Fprintf(os.Stderr, "download FRP module: %v\n", err)
		os.Exit(1)
	}

	moduleDirCmd := exec.Command(goBin, "list", "-m", "-f={{.Dir}}", "github.com/fatedier/frp")
	moduleDirCmd.Stderr = os.Stderr
	moduleDir, err := moduleDirCmd.Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve FRP module directory: %v\n", err)
		os.Exit(1)
	}

	frpDir := strings.TrimSpace(string(moduleDir))
	if frpDir == "" {
		fmt.Fprintln(os.Stderr, "Go returned an empty FRP module directory")
		os.Exit(1)
	}

	webDir := filepath.Join(frpDir, "web")
	distIndex := filepath.Join(frpDir, "web", "frps", "dist", "index.html")
	if _, err := os.Stat(distIndex); err == nil {
		return
	}

	fmt.Println("Building the embedded FRPS dashboard assets...")
	if err := run(webDir, "npm", "ci"); err != nil {
		fmt.Fprintf(os.Stderr, "install FRP web dependencies (Node.js 24 and npm are required): %v\n", err)
		os.Exit(1)
	}
	if err := run(webDir, "npm", "run", "build", "--workspace", "frps"); err != nil {
		fmt.Fprintf(os.Stderr, "build FRPS dashboard assets: %v\n", err)
		os.Exit(1)
	}
	if _, err := os.Stat(distIndex); err != nil {
		fmt.Fprintf(os.Stderr, "FRPS dashboard build did not produce %s: %v\n", distIndex, err)
		os.Exit(1)
	}
}
