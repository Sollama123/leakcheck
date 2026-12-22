package scan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode/utf16"
)

// listFiles names every file you would actually upload: tracked plus untracked
// non-ignored files inside git, or a plain directory walk outside git.
func listFiles(root string, repo bool, unreadable *int) ([]string, error) {
	if !repo {
		return walkFiles(root, unreadable)
	}
	out, err := gitOut(root, "ls-files", "-z", "-co", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	var files []string
	prev := ""
	for _, p := range strings.Split(out, "\x00") {
		if p != "" && p != prev { // unmerged files are listed once per stage
			files = append(files, p)
			prev = p
		}
	}
	return files, nil
}

// scanTree reads and checks files on all cores; results keep the file order.
func scanTree(root string, files []string, ig *ignoreList, maxBytes int64, r *Report) []Finding {
	results := make([][]Finding, len(files))
	var mu sync.Mutex
	var wg sync.WaitGroup
	next := make(chan int)
	count := func(n *int) { mu.Lock(); *n++; mu.Unlock() }
	for w := 0; w < runtime.GOMAXPROCS(0); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				rel := filepath.ToSlash(files[i])
				full := filepath.Join(root, filepath.FromSlash(rel))
				// Lstat: git stores a symlink as its target path, and following it
				// would read files outside the project.
				fi, err := os.Lstat(full)
				switch {
				case os.IsNotExist(err): // tracked but deleted
				case err != nil:
					count(&r.Skipped.Unreadable)
				case fi.IsDir():
					count(&r.Skipped.Submodules)
				case !fi.Mode().IsRegular():
				case fi.Size() > maxBytes:
					mu.Lock()
					r.skipLarge(rel)
					mu.Unlock()
				default:
					data, err := os.ReadFile(full)
					if err != nil {
						count(&r.Skipped.Unreadable)
						continue
					}
					data = decodeUTF16(data)
					if isBinary(data) {
						count(&r.Skipped.Binary)
						continue
					}
					count(&r.FilesScanned)
					results[i] = scanText(string(data), rel, "tree", "", "", 1)
				}
			}
		}()
	}
	for i := range files {
		if !ig.Match(filepath.ToSlash(files[i])) {
			next <- i
		}
	}
	close(next)
	wg.Wait()
	var out []Finding
	for _, f := range results {
		out = append(out, f...)
	}
	return out
}

// decodeUTF16 converts BOM-marked UTF-16 (common for Windows-made files), which
// would otherwise look binary.
func decodeUTF16(data []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return data
	}
	u := make([]uint16, 0, len(data)/2)
	for i := 2; i+1 < len(data); i += 2 {
		u = append(u, order.Uint16(data[i:]))
	}
	return []byte(string(utf16.Decode(u)))
}

// walkFiles lists regular files under root for the non-git fallback. It skips
// .git, .hg, .svn and node_modules; everything else (including dotfiles such
// as .env) is scanned.
func walkFiles(root string, unreadable *int) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == root {
				return err
			}
			*unreadable++
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".hg", ".svn", "node_modules":
				if path != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", root, err)
	}
	return files, nil
}

// isBinary reports whether data looks binary: a NUL byte in the first 8 KB.
func isBinary(data []byte) bool {
	probe := data
	if len(probe) > binaryProbeBytes {
		probe = probe[:binaryProbeBytes]
	}
	return bytes.IndexByte(probe, 0) >= 0
}
