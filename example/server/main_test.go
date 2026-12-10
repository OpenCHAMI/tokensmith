// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMainProcess(t *testing.T) {
	if os.Getenv("TOKENSMITH_EXAMPLE_CHILD") == "1" {
		main()
		return
	}
	for _, name := range []string{"invalid temporary directory", "listener failure"} {
		t.Run(name, func(t *testing.T) {
			// Given: isolated stores and a controlled startup failure.
			dir := t.TempDir()
			tmp := dir
			if name == "invalid temporary directory" {
				tmp = filepath.Join(dir, "file")
				if err := os.WriteFile(tmp, []byte("file"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				listener, err := net.Listen("tcp", ":8080")
				if err != nil {
					t.Skipf("cannot reserve example port: %v", err)
				}
				t.Cleanup(func() {
					if err := listener.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainProcess$")
			command.Env = append(os.Environ(), "TOKENSMITH_EXAMPLE_CHILD=1", "TMPDIR="+tmp)
			command.Dir = dir
			// When
			output, err := command.CombinedOutput()
			// Then: main must report failure to its process supervisor after cleanup.
			if ctx.Err() != nil {
				t.Fatalf("child timeout: %s", output)
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("want exit 1, got %v: %s", err, output)
			}
			if name == "invalid temporary directory" && (!strings.Contains(string(output), "create token service") || !strings.Contains(string(output), tmp)) {
				t.Fatalf("child did not fail constructing token service with temporary path %q: %s", tmp, output)
			}
			if name == "listener failure" && !strings.Contains(string(output), "listen tcp :8080") {
				t.Fatalf("child did not reach listener: %s", output)
			}
		})
	}
}
