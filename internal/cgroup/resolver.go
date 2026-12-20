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

// Resolver caches cgroup ID -> Info. Lookups never block on I/O: unknown IDs
// are resolved by a background rescan of the cgroup hierarchy.
type Resolver struct {
	Root         string // cgroup2 mount, default /sys/fs/cgroup
	DockerSocket string // default /var/run/docker.sock

	mu        sync.Mutex
	byID      map[uint64]Info
	missing   map[uint64]time.Time // unknown IDs and when we last asked for them
	dockerCli *http.Client
	// container id -> name; failures are retried after nameRetry
	names    map[string]string
	nameFail map[string]time.Time
	rescan   chan struct{}
}

const (
	nameRetry   = 30 * time.Second
	missingTTL  = 10 * time.Second
	maxMissing  = 4096
	rescanEvery = time.Second
)

// NewResolver scans the hierarchy once and then resolves new IDs in the background.
func NewResolver() *Resolver {
	r := &Resolver{Root: "/sys/fs/cgroup", DockerSocket: "/var/run/docker.sock"}
	r.init()
	r.scan()
	go r.loop()
	return r
}

func (r *Resolver) init() {
	r.byID = map[uint64]Info{}
	r.missing = map[uint64]time.Time{}
	r.names = map[string]string{}
	r.nameFail = map[string]time.Time{}
	r.rescan = make(chan struct{}, 1)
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

// Lookup returns what is known about id right now. Unknown IDs schedule a
// background rescan and come back as "cgroup#<id>" until it finishes.
func (r *Resolver) Lookup(id uint64) Info {
	if id == 0 {
		return Info{ID: 0, Kind: "idle", Name: "idle"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if inf, ok := r.byID[id]; ok {
		return inf
	}
	if t, ok := r.missing[id]; !ok || time.Since(t) > missingTTL {
		if len(r.missing) >= maxMissing {
			r.missing = map[uint64]time.Time{}
		}
		r.missing[id] = time.Now()
		select {
		case r.rescan <- struct{}{}:
		default:
		}
	}
	return Info{ID: id, Kind: "unknown", Name: "cgroup#" + itoa(id)}
}

func (r *Resolver) loop() {
	retry := time.NewTicker(nameRetry)
	defer retry.Stop()
	for {
		select {
		case <-r.rescan:
		case <-retry.C:
			// containers whose Docker name lookup failed get another try
			r.mu.Lock()
			pending := len(r.nameFail) > 0
			r.mu.Unlock()
			if !pending {
				continue
			}
		}
		r.scan()
		time.Sleep(rescanEvery)
	}
}

// scan walks the hierarchy and asks Docker for names without holding the
// lock, then merges the result.
func (r *Resolver) scan() {
	found := map[uint64]Info{}
	_ = filepath.WalkDir(r.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil // unreadable subtrees are skipped, not fatal
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		rel, err := filepath.Rel(r.Root, p)
		if err != nil {
			return nil
		}
		if rel == "." {
			rel = "/"
		}
		inf := Classify(rel)
		inf.ID = st.Ino
		found[st.Ino] = inf
		return nil
	})

	r.mu.Lock()
	need := []string{}
	for _, inf := range found {
		if inf.Kind != "container" || inf.Container == "" {
			continue
		}
		if _, ok := r.names[inf.Container]; ok {
			continue
		}
		if t, ok := r.nameFail[inf.Container]; ok && time.Since(t) < nameRetry {
			continue
		}
		need = append(need, inf.Container)
	}
	r.mu.Unlock()

	got := map[string]string{}
	failed := []string{}
	for _, id := range need {
		if n := r.dockerName(id); n != "" {
			got[id] = n
		} else {
			failed = append(failed, id)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	for id, n := range got {
		r.names[id] = n
		delete(r.nameFail, id)
	}
	for _, id := range failed {
		r.nameFail[id] = time.Now()
	}
	present := map[string]bool{}
	for _, inf := range found {
		if inf.Container != "" {
			present[inf.Container] = true
		}
	}
	for id := range r.names {
		if !present[id] {
			delete(r.names, id)
		}
	}
	for id := range r.nameFail {
		if !present[id] {
			delete(r.nameFail, id)
		}
	}
	// Rebuild: cgroups that disappeared are dropped, so the map stays bounded.
	byID := make(map[uint64]Info, len(found))
	for ino, inf := range found {
		if n := r.names[inf.Container]; inf.Container != "" && n != "" {
			inf.Name = n
		}
		byID[ino] = inf
		delete(r.missing, ino)
	}
	// keep names of cgroups that just went away for a little while, so late
	// events about them still read well
	for ino, inf := range r.byID {
		if _, ok := byID[ino]; !ok && len(byID) < 2*len(found)+64 {
			byID[ino] = inf
		}
	}
	r.byID = byID
}

// dockerName asks the Docker API for a container's name. No locks held.
func (r *Resolver) dockerName(id string) string {
	if _, err := os.Stat(r.DockerSocket); err != nil {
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
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&v) != nil {
		return ""
	}
	return strings.TrimPrefix(v.Name, "/")
}

var (
	// Anchored to where Docker puts containers, so a delegated cgroup elsewhere
	// cannot borrow a container's identity by its directory name.
	reDockerScope = regexp.MustCompile(`^(?:system\.slice|[\w@.-]+\.slice(?:/[\w@.-]+\.slice)*)/docker-([0-9a-f]{64})\.scope$`)
	reDockerDir   = regexp.MustCompile(`^docker/([0-9a-f]{64})$`)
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
