// conntrack-raw archives kernel metadata verbatim; interpretation belongs to the controller.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func run(path, sourceCIDR string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	// Never truncate a previously collected stream on restart.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() { file.Close() }()
	args := []string{"-E", "-e", "NEW,UPDATE,DESTROY", "-o", "timestamp,extended,id", "-b", "8388608"}
	if sourceCIDR != "" {
		args = append(args, "--orig-src", sourceCIDR)
	}
	command := exec.Command("conntrack", args...)
	stdout, err := command.StdoutPipe()
	if err != nil {
		return err
	}
	command.Stderr = os.Stderr // ENOBUFS is visible in the service journal, never hidden.
	if err = command.Start(); err != nil {
		return err
	}
	defer func() { _ = command.Process.Kill(); _ = command.Wait() }()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		wrapped, err := json.Marshal(map[string]string{"log": scanner.Text(), "time": time.Now().UTC().Format(time.RFC3339Nano)})
		if err != nil {
			return err
		}
		if _, err = file.Write(append(wrapped, '\n')); err != nil {
			return err
		}
		info, err := file.Stat()
		if err != nil {
			return err
		}
		if info.Size() >= 32<<20 {
			// The agent tails the previous inode. Retain one generation for lagging readers.
			if err = file.Sync(); err != nil {
				return err
			}
			if err = file.Close(); err != nil {
				return err
			}
			if err = os.Rename(path, path+".1"); err != nil {
				return err
			}
			file, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
		}
	}
	if err = scanner.Err(); err != nil {
		return err
	}
	return fmt.Errorf("conntrack event stream stopped")
}

func main() {
	path := flag.String("output", "/var/lib/o3-agent/conntrack.jsonl", "raw metadata file")
	sourceCIDR := flag.String("source-cidr", "", "optional managed container source subnet")
	flag.Parse()
	if err := run(*path, *sourceCIDR); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
