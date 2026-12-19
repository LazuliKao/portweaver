package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func run(dir, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// copyTree makes a writable copy of a Go module-cache directory. Go's module
// cache is read-only, but npm and the frontend build need to write node_modules
// and web/frps/dist.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(dst, 0o755)
		}
		if entry.IsDir() && entry.Name() == ".git" {
			return filepath.SkipDir
		}

		target := filepath.Join(dst, rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm()|0o700)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}

		in, err := os.Open(path)
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm()|0o600)
		if err != nil {
			_ = in.Close()
			return err
		}
		_, copyErr := io.Copy(out, in)
		inCloseErr := in.Close()
		outCloseErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if inCloseErr != nil {
			return inCloseErr
		}
		return outCloseErr
	})
}

func main() {
	goBin := os.Getenv("PORTWEAVER_GO")
	if goBin == "" {
		goBin = "go"
	}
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

	// Copy the dependency out of the read-only Go module cache before running npm.
	writableFRP := filepath.Join(workDir, "frp")
	if err := os.RemoveAll(writableFRP); err != nil {
		fmt.Fprintf(os.Stderr, "clean writable FRP directory: %v\n", err)
		os.Exit(1)
	}
	if err := copyTree(frpDir, writableFRP); err != nil {
		fmt.Fprintf(os.Stderr, "copy FRP module to writable directory: %v\n", err)
		os.Exit(1)
	}

	webDir := filepath.Join(writableFRP, "web")
	distIndex := filepath.Join(writableFRP, "web", "frps", "dist", "index.html")
	if _, err := os.Stat(distIndex); err != nil {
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

	moduleRoot, err := filepath.Abs(".")
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve PortWeaver Go module directory: %v\n", err)
		os.Exit(1)
	}
	goWork := "go 1.26.0\n\nuse " + strconv.Quote(moduleRoot) +
		"\n\nreplace github.com/fatedier/frp => " + strconv.Quote(writableFRP) + "\n"
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "create FRPS web work directory: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(workDir, "go.work"), []byte(goWork), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write Go workspace file: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("FRPS dashboard assets prepared; Go workspace: %s\n", filepath.Join(workDir, "go.work"))
}
