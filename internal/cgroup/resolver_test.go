package cgroup

import (
	"os"
	"syscall"
	"testing"
)

func TestClassify(t *testing.T) {
	id := "3f4c2b1a0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b"
	cases := []struct{ path, kind, name string }{
		{"/", "host", "host"},
		{"system.slice/docker-" + id + ".scope", "container", "docker:3f4c2b1a0e9d"},
		{"docker/" + id, "container", "docker:3f4c2b1a0e9d"},
		{"lab.slice/lab-disk.slice/docker-" + id + ".scope", "container", "docker:3f4c2b1a0e9d"},
		{"user.slice/user-1000.slice/user@1000.service/fake/docker-" + id + ".scope", "service", "docker-" + id + ".scope"},
		{"kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234abcd_5678_90ab_cdef_1234567890ab.slice/cri-containerd-" + id + ".scope",
			"container", "k8s pod 1234abcd / 3f4c2b1a0e9d"},
		{"system.slice/postgresql@16-main.service", "service", "postgresql@16-main.service"},
		{"user.slice/user-0.slice/session-3.scope", "service", "session-3.scope"},
		{"some/odd/group", "unknown", "some/odd/group"},
	}
	for _, c := range cases {
		got := Classify(c.path)
		if got.Kind != c.kind || got.Name != c.name {
			t.Errorf("%s: got %s/%q want %s/%q", c.path, got.Kind, got.Name, c.kind, c.name)
		}
	}
}

func TestResolverScanAndUnknown(t *testing.T) {
	root := t.TempDir()
	id := "3f4c2b1a0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b"
	dir := root + "/system.slice/docker-" + id + ".scope"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	r := &Resolver{Root: root, DockerSocket: root + "/no.sock"}
	r.init()
	r.scan()
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	if got := r.Lookup(st.Ino); got.Name != "docker:3f4c2b1a0e9d" {
		t.Fatalf("got %+v", got)
	}
	if got := r.Lookup(999999999); got.Kind != "unknown" {
		t.Fatalf("got %+v", got)
	}
	select {
	case <-r.rescan:
	default:
		t.Fatal("unknown id should schedule a rescan")
	}
}
