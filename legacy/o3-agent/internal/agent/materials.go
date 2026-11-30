package agent

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/mehrnet/o3-agent/internal/model"
)

var sharedConfigRevision = regexp.MustCompile(`^revisions/[a-f0-9]{20}$`)

func materialRoots(state model.DesiredState) (map[string]string, error) {
	roots := make(map[string]string, len(state.Containers))
	for _, container := range state.Containers {
		for _, mount := range container.Mounts {
			clean := filepath.Clean(mount.Source)
			containerRoot := "/var/lib/o3/" + container.Name
			if mount.Target == "/etc/o3-shared" {
				relative, err := filepath.Rel(containerRoot+"/config", clean)
				if err != nil || !sharedConfigRevision.MatchString(filepath.ToSlash(relative)) || !mount.ReadOnly {
					return nil, fmt.Errorf("container %s has unsupported shared config root %q", container.Name, mount.Source)
				}
				roots[container.Name] = containerRoot + "/config"
				continue
			}
			if mount.Target == "/var/lib/o3-shared" {
				relative, err := filepath.Rel(containerRoot, clean)
				if err != nil || relative != "state" || mount.ReadOnly {
					return nil, fmt.Errorf("container %s has unsupported shared state root %q", container.Name, mount.Source)
				}
				continue
			}
			if mount.Target == "/var/lib/pg-node" || mount.Target == "/var/lib/marzban-node" ||
				mount.Target == "/var/lib/o3-node" || mount.Target == "/var/lib/o3-postgres" {
				if clean != containerRoot {
					return nil, fmt.Errorf("container %s has unsupported material root %q", container.Name, mount.Source)
				}
				roots[container.Name] = clean
			}
		}
		if container.Name == "o3-shared-node" && roots[container.Name] == "" {
			return nil, fmt.Errorf("container %s has no read-only shared config mount", container.Name)
		}
		if container.Name == "o3-shared-node" {
			stateMountFound := false
			for _, mount := range container.Mounts {
				if mount.Target == "/var/lib/o3-shared" &&
					filepath.Clean(mount.Source) == "/var/lib/o3/"+container.Name+"/state" &&
					!mount.ReadOnly {
					stateMountFound = true
				}
			}
			if !stateMountFound {
				return nil, fmt.Errorf("container %s has no writable shared state mount", container.Name)
			}
		}
	}
	return roots, nil
}

func applyMaterials(state model.DesiredState) error {
	roots, err := materialRoots(state)
	if err != nil {
		return err
	}
	for _, material := range state.Materials {
		root := roots[material.Container]
		if root == "" {
			return fmt.Errorf("container %s has no writable material mount", material.Container)
		}
		content, err := base64.StdEncoding.DecodeString(material.ContentBase64)
		if err != nil {
			return fmt.Errorf("decode material %s/%s: %w", material.Container, material.Path, err)
		}
		target := filepath.Join(root, filepath.FromSlash(material.Path))
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		tmp := target + ".o3-tmp"
		if err := os.WriteFile(tmp, content, os.FileMode(material.Mode)); err != nil {
			return err
		}
		if err := os.Chmod(tmp, os.FileMode(material.Mode)); err != nil {
			return err
		}
		if err := os.Rename(tmp, target); err != nil {
			return err
		}
	}
	return nil
}

func verifyMaterials(state model.DesiredState) []string {
	roots, err := materialRoots(state)
	if err != nil {
		return []string{err.Error()}
	}
	reasons := []string{}
	for _, material := range state.Materials {
		root := roots[material.Container]
		if root == "" {
			reasons = append(reasons, fmt.Sprintf("container %s has no writable material mount", material.Container))
			continue
		}
		expected, err := base64.StdEncoding.DecodeString(material.ContentBase64)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("material %s/%s is invalid", material.Container, material.Path))
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(material.Path))
		actual, readErr := os.ReadFile(target)
		info, statErr := os.Stat(target)
		if readErr != nil || statErr != nil {
			reasons = append(reasons, fmt.Sprintf("material %s/%s is missing", material.Container, material.Path))
			continue
		}
		if !bytes.Equal(actual, expected) {
			reasons = append(reasons, fmt.Sprintf("material %s/%s content drifted", material.Container, material.Path))
		}
		if uint32(info.Mode().Perm()) != material.Mode {
			reasons = append(reasons, fmt.Sprintf("material %s/%s mode drifted", material.Container, material.Path))
		}
	}
	return reasons
}
