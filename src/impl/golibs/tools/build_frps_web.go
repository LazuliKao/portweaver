package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const frpRepository = "https://github.com/LazuliKao/frp.git"
const frpCommit = "189fade4942d1ea172988e73938edea762db4beb"

func run(dir, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func output(dir, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Stderr = os.Stderr
	data, err := cmd.Output()
	return strings.TrimSpace(string(data)), err
}

func main() {
	workDir := os.Getenv("PORTWEAVER_FRPS_WEB_WORKDIR")
	if workDir == "" {
		fmt.Fprintln(os.Stderr, "PORTWEAVER_FRPS_WEB_WORKDIR is required")
		os.Exit(1)
	}
	workDir, err := filepath.Abs(workDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve FRPS web work directory: %v\n", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "create FRPS web work directory: %v\n", err)
		os.Exit(1)
	}

	// Clone the fork's default branch on every build instead of resolving the
	// fixed pseudo-version in go.mod. This intentionally tracks the latest
	// commit published to the fork's default branch.
	frpDir := filepath.Join(workDir, "frp")
	if err := os.RemoveAll(frpDir); err != nil {
		fmt.Fprintf(os.Stderr, "clean FRP checkout: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Fetching latest FRP source from %s (default branch)...\n", frpRepository)
	if err := run(workDir, "git", "clone", "--depth", "1", frpRepository, frpDir); err != nil {
		fmt.Fprintf(os.Stderr, "clone latest FRP source: %v\n", err)
		os.Exit(1)
	}
	commit, err := output(frpDir, "git", "rev-parse", "HEAD")
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve FRP commit: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Using FRP commit: %s\n", commit)

	distIndex := filepath.Join(frpDir, "web", "frps", "dist", "index.html")
	if _, err := os.Stat(distIndex); err != nil {
		fmt.Println("Building the embedded FRPS dashboard assets...")
		webDir := filepath.Join(frpDir, "web")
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

	moduleRoot, err := filepath.Abs(".")
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve PortWeaver Go module directory: %v\n", err)
		os.Exit(1)
	}
	goWork := "go 1.26.0\n\nuse " + strconv.Quote(moduleRoot) +
		"\n\nreplace github.com/fatedier/frp => " + strconv.Quote(frpDir) + "\n"
	if err := os.WriteFile(filepath.Join(workDir, "go.work"), []byte(goWork), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write Go workspace file: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Latest FRP source and dashboard assets prepared; Go workspace: %s\n", filepath.Join(workDir, "go.work"))
}
