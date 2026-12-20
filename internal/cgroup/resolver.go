// Package cgroup turns cgroup v2 IDs into human names (Docker containers,
// Kubernetes pods, systemd units).
package cgroup

import (
	"context"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Info describes one cgroup.
type Info struct {
	ID        uint64
	Path      string // relative to the cgroup2 mount, e.g. "system.slice/docker-<id>.scope"
	Kind      string // "container", "pod", "service", "host", "idle", "unknown"
	Name      string // best human name
	Container string // container ID if any
}

// Resolver caches cgroup ID -> Info.
type Resolver struct {
	Root         string // cgroup2 mount, default /sys/fs/cgroup
	DockerSocket string // default /var/run/docker.sock

	mu        sync.Mutex
	byID      map[uint64]Info
	lastWalk  time.Time
	dockerCli *http.Client
	names     map[string]string // container id -> name
	missing   map[uint64]time.Time
}

// NewResolver returns a resolver using the default paths.
func NewResolver() *Resolver {
	r := &Resolver{Root: "/sys/fs/cgroup", DockerSocket: "/var/run/docker.sock"}
	r.init()
	return r
}

func (r *Resolver) init() {
	r.byID = map[uint64]Info{}
	r.names = map[string]string{}
	r.missing = map[uint64]time.Time{}
	sock := r.DockerSocket
	r.dockerCli = &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}

// Lookup returns the Info for id, rescanning the hierarchy at most once per second
// when the id is unknown.
func (r *Resolver) Lookup(id uint64) Info {
	if id == 0 {
		return Info{ID: 0, Kind: "idle", Name: "idle"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if inf, ok := r.byID[id]; ok {
		return inf
	}
	// Unknown IDs (e.g. cgroups that already went away) trigger at most one
	// rescan per 10s each, and all rescans at most one per second.
	if t, ok := r.missing[id]; (!ok || time.Since(t) > 10*time.Second) && time.Since(r.lastWalk) > time.Second {
		r.walk()
		if inf, ok := r.byID[id]; ok {
			delete(r.missing, id)
			return inf
		}
		r.missing[id] = time.Now()
	}
	return Info{ID: id, Kind: "unknown", Name: "cgroup#" + itoa(id)}
}

func (r *Resolver) walk() {
	r.lastWalk = time.Now()
	_ = filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		rel, _ := filepath.Rel(r.Root, p)
		if rel == "." {
			rel = "/"
		}
		if _, seen := r.byID[st.Ino]; seen {
			return nil
		}
		inf := Classify(rel)
		inf.ID = st.Ino
		if inf.Kind == "container" && inf.Container != "" {
			if n := r.dockerName(inf.Container); n != "" {
				inf.Name = n
			}
		}
		r.byID[st.Ino] = inf
		return nil
	})
}

func (r *Resolver) dockerName(id string) string {
	if n, ok := r.names[id]; ok {
		return n
	}
	if _, err := os.Stat(r.DockerSocket); err != nil {
		r.names[id] = ""
		return ""
	}
	resp, err := r.dockerCli.Get("http://docker/containers/" + id + "/json")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var v struct {
		Name string `json:"Name"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&v) != nil {
		r.names[id] = ""
		return ""
	}
	n := strings.TrimPrefix(v.Name, "/")
	r.names[id] = n
	return n
}

var (
	reDockerScope = regexp.MustCompile(`docker-([0-9a-f]{64})\.scope`)
	reDockerDir   = regexp.MustCompile(`(?:^|/)docker/([0-9a-f]{64})(?:/|$)`)
	reCRI         = regexp.MustCompile(`(?:cri-containerd|crio|containerd)-([0-9a-f]{64})\.scope`)
	reCRIDir      = regexp.MustCompile(`kubepods.*/([0-9a-f]{64})(?:/|$)`)
	rePod         = regexp.MustCompile(`pod([0-9a-f_\-]{36})`)
	reLibpod      = regexp.MustCompile(`libpod-([0-9a-f]{64})\.scope`)
)

// Classify derives kind/name from a cgroup path alone (no API calls).
func Classify(rel string) Info {
	inf := Info{Path: rel, Kind: "unknown", Name: rel}
	switch {
	case rel == "/" || rel == "":
		inf.Kind, inf.Name = "host", "host"
		return inf
	}
	if m := reDockerScope.FindStringSubmatch(rel); m != nil {
		return container(inf, m[1], "docker")
	}
	if m := reDockerDir.FindStringSubmatch(rel); m != nil {
		return container(inf, m[1], "docker")
	}
	if m := reLibpod.FindStringSubmatch(rel); m != nil {
		return container(inf, m[1], "podman")
	}
	if m := reCRI.FindStringSubmatch(rel); m != nil {
		inf = container(inf, m[1], "k8s")
		if p := rePod.FindStringSubmatch(rel); p != nil {
			inf.Name = "k8s pod " + strings.ReplaceAll(p[1], "_", "-")[:8] + " / " + m[1][:12]
		}
		return inf
	}
	if strings.Contains(rel, "kubepods") {
		if m := reCRIDir.FindStringSubmatch(rel); m != nil {
			return container(inf, m[1], "k8s")
		}
		if p := rePod.FindStringSubmatch(rel); p != nil {
			inf.Kind = "pod"
			inf.Name = "k8s pod " + strings.ReplaceAll(p[1], "_", "-")
			return inf
		}
	}
	base := filepath.Base(rel)
	if strings.HasSuffix(base, ".service") || strings.HasSuffix(base, ".scope") {
		inf.Kind = "service"
		inf.Name = base
		return inf
	}
	return inf
}

func container(inf Info, id, rt string) Info {
	inf.Kind = "container"
	inf.Container = id
	inf.Name = rt + ":" + id[:12]
	return inf
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
