// Package evidence provides the read-only evidence sources that checks consume
// and the access profiles they must declare before running. Separating
// collection (a Source) from evaluation (a Check) lets checks be tested against
// fixtures without a privileged or live environment, and makes every required
// access explicit. See docs/safety-contract.md.
package evidence

import (
	"os"
	"syscall"
)

// Source is a read-only view of the evidence a check may read. All methods are
// non-mutating; there is deliberately no write or exec capability on this
// interface.
type Source interface {
	// ReadFile returns the file contents and true, or "" and false if the file
	// is unavailable. It never raises.
	ReadFile(path string) (string, bool)
	// Exists reports whether a path exists (without following into it).
	Exists(path string) bool
	// ReadLink returns a symlink's target and true, or "" and false. Used to
	// read /proc/<pid>/ns/<ns> namespace inode identities.
	ReadLink(path string) (string, bool)
	// ListDir returns a directory's entry names and true, or nil and false.
	ListDir(path string) ([]string, bool)
	// IsWritable reports whether the current process could write to path, using
	// permission metadata only (access(2) with W_OK). It never opens, writes,
	// or probes the file — the read-only safety contract forbids open-probes —
	// and returns false for a nonexistent path or on any error.
	IsWritable(path string) bool
	// IsSocket reports whether path is a UNIX-domain socket, by file-type
	// metadata only (lstat); it never connects to the socket.
	IsSocket(path string) bool
	// IsReadable reports whether the current process could read path, by
	// access(2) R_OK permission metadata only. It never opens the file or reads
	// its contents, so it does not collect data merely because a path exists.
	IsReadable(path string) bool
}

// OSSource reads from the real filesystem of the current process.
type OSSource struct{}

func (OSSource) ReadFile(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func (OSSource) Exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func (OSSource) ReadLink(path string) (string, bool) {
	t, err := os.Readlink(path)
	if err != nil {
		return "", false
	}
	return t, true
}

func (OSSource) ListDir(path string) ([]string, bool) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, false
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, true
}

const (
	rOK = 0x4 // POSIX R_OK for access(2); portable across linux/darwin.
	wOK = 0x2 // POSIX W_OK for access(2).
)

func (OSSource) IsWritable(path string) bool {
	return syscall.Access(path, wOK) == nil
}

func (OSSource) IsReadable(path string) bool {
	return syscall.Access(path, rOK) == nil
}

func (OSSource) IsSocket(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeSocket != 0
}

// MapSource is an in-memory Source for tests and offline evidence. A path in
// Files, Links, or Entries exists; Dirs marks paths that exist but are neither
// readable files nor listed directories. Writable marks paths the fixture
// reports as writable to IsWritable; Sockets marks paths reported as UNIX
// sockets to IsSocket; Readable marks paths reported as readable to IsReadable
// (a path in Files is readable too).
type MapSource struct {
	Files    map[string]string
	Dirs     map[string]bool
	Links    map[string]string
	Entries  map[string][]string
	Writable map[string]bool
	Sockets  map[string]bool
	Readable map[string]bool
}

func (m MapSource) ReadFile(path string) (string, bool) {
	v, ok := m.Files[path]
	return v, ok
}

func (m MapSource) Exists(path string) bool {
	if _, ok := m.Files[path]; ok {
		return true
	}
	if _, ok := m.Links[path]; ok {
		return true
	}
	if _, ok := m.Entries[path]; ok {
		return true
	}
	if m.Sockets[path] {
		return true
	}
	return m.Dirs[path]
}

func (m MapSource) ReadLink(path string) (string, bool) {
	v, ok := m.Links[path]
	return v, ok
}

func (m MapSource) ListDir(path string) ([]string, bool) {
	v, ok := m.Entries[path]
	return v, ok
}

func (m MapSource) IsWritable(path string) bool {
	return m.Writable[path]
}

func (m MapSource) IsSocket(path string) bool {
	return m.Sockets[path]
}

func (m MapSource) IsReadable(path string) bool {
	if m.Readable[path] {
		return true
	}
	_, ok := m.Files[path]
	return ok
}

// AccessProfile declares, before a check runs, what the check may touch. The
// evaluator can refuse a check whose profile exceeds the active mode, and the
// safety tests assert that no check declares a mutating or forbidden access.
type AccessProfile struct {
	// LocalReads: reads current-process/container metadata (/proc, /sys, files).
	LocalReads bool
	// KubernetesReads: in-cluster GET/LIST of permitted objects (needs --active).
	KubernetesReads bool
	// AuthorizationReviews: non-persistent SelfSubject*Review (needs --active).
	AuthorizationReviews bool
	// NetworkEndpoints: bounded, read-only endpoints the check may contact.
	NetworkEndpoints []string
}

// NeedsActive reports whether the profile requires the read-only active mode
// (any network or Kubernetes access). Local-only checks run by default.
func (a AccessProfile) NeedsActive() bool {
	return a.KubernetesReads || a.AuthorizationReviews || len(a.NetworkEndpoints) > 0
}

// LocalOnly is the profile for a check that reads only local metadata.
var LocalOnly = AccessProfile{LocalReads: true}
