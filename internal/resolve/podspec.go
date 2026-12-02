package resolve

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// SourceKind is the API object a volume projects.
type SourceKind string

const (
	SecretSource    SourceKind = "Secret"
	ConfigMapSource SourceKind = "ConfigMap"
)

// Source names a Secret or ConfigMap in the pod's namespace.
type Source struct {
	Kind SourceKind
	Name string
}

func (s Source) String() string { return s.Kind.lower() + "/" + s.Name }

func (k SourceKind) lower() string { return strings.ToLower(string(k)) }

// Location is where one key of a source appears in a container.
type Location struct {
	Volume    string // the pod volume
	MountPath string // inside the container
	// File is the key's path inside the volume, after the volume's items
	// mapping; empty when no key was asked for.
	File string
	// SubPath: the mount is one file bind-mounted by subPath, which the
	// kubelet never updates.
	SubPath bool
}

// ErrNotProjected: no volume of the container projects the source's key.
var ErrNotProjected = errors.New("not projected by a volume of the container")

// EnvUses returns the container's environment variables that take key of src
// (any key when key is empty): the name of an env entry whose valueFrom names
// it, and for an envFrom of the whole source the prefixed key, or
// "envFrom <prefix>*" without a key. An explicit env entry of the same name
// overrides envFrom, as in the kubelet. The kubelet resolves both when the
// container starts and never updates them. Whether the key exists in the
// object is not checked.
func EnvUses(pod *corev1.Pod, container string, src Source, key string) []string {
	var out []string
	for _, c := range pod.Spec.Containers {
		if c.Name != container {
			continue
		}
		explicit := map[string]bool{}
		for _, e := range c.Env {
			explicit[e.Name] = true
		}
		for _, e := range c.Env {
			if e.ValueFrom == nil {
				continue
			}
			switch r := e.ValueFrom; {
			case r.SecretKeyRef != nil && src.Kind == SecretSource && r.SecretKeyRef.Name == src.Name && (key == "" || r.SecretKeyRef.Key == key),
				r.ConfigMapKeyRef != nil && src.Kind == ConfigMapSource && r.ConfigMapKeyRef.Name == src.Name && (key == "" || r.ConfigMapKeyRef.Key == key):
				out = append(out, e.Name)
			}
		}
		for _, e := range c.EnvFrom {
			if (e.SecretRef != nil && src.Kind == SecretSource && e.SecretRef.Name == src.Name) ||
				(e.ConfigMapRef != nil && src.Kind == ConfigMapSource && e.ConfigMapRef.Name == src.Name) {
				switch {
				case key == "":
					out = append(out, "envFrom "+e.Prefix+"*")
				case !explicit[e.Prefix+key]:
					out = append(out, e.Prefix+key)
				}
			}
		}
	}
	return out
}

// Locate finds every place the container sees key of src, from the pod
// spec. With an empty key it returns every mount of a volume that projects
// src. A volume with an items list projects only the listed keys, under
// their mapped paths; a key it does not list is not in that volume.
func Locate(pod *corev1.Pod, container string, src Source, key string) ([]Location, error) {
	var ctr *corev1.Container
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == container {
			ctr = &pod.Spec.Containers[i]
		}
	}
	if ctr == nil {
		return nil, fmt.Errorf("pod %s/%s has no container %q", pod.Namespace, pod.Name, container)
	}

	// file[volume] is the key's path in each volume that projects it.
	file := map[string]string{}
	for _, v := range pod.Spec.Volumes {
		if f, ok := projects(v.VolumeSource, src, key); ok {
			file[v.Name] = f
		}
	}
	if len(file) == 0 {
		what := src.String()
		if key != "" {
			what = fmt.Sprintf("key %q of %s", key, src)
		}
		return nil, fmt.Errorf("no volume of pod %s/%s projects %s: %w", pod.Namespace, pod.Name, what, ErrNotProjected)
	}

	var out []Location
	for _, m := range ctr.VolumeMounts {
		f, ok := file[m.Name]
		if !ok {
			continue
		}
		switch {
		case m.SubPathExpr != "":
			return nil, fmt.Errorf("volume %s is mounted at %s with subPathExpr, which is resolved per pod; pass --mount", m.Name, m.MountPath)
		case m.SubPath == "":
			out = append(out, Location{Volume: m.Name, MountPath: m.MountPath, File: f})
		case key == "" || path.Clean(m.SubPath) == path.Clean(f):
			out = append(out, Location{Volume: m.Name, MountPath: m.MountPath, File: f, SubPath: true})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("container %s does not mount a volume that projects %s (volumes: %s): %w",
			container, src, strings.Join(keys(file), ", "), ErrNotProjected)
	}
	return out, nil
}

// projects reports whether the volume source contains key of src, and the
// key's path inside the volume.
func projects(vs corev1.VolumeSource, src Source, key string) (string, bool) {
	switch {
	case vs.Secret != nil && src.Kind == SecretSource && vs.Secret.SecretName == src.Name:
		return mapped(vs.Secret.Items, key)
	case vs.ConfigMap != nil && src.Kind == ConfigMapSource && vs.ConfigMap.Name == src.Name:
		return mapped(vs.ConfigMap.Items, key)
	case vs.Projected != nil:
		for _, p := range vs.Projected.Sources {
			switch {
			case p.Secret != nil && src.Kind == SecretSource && p.Secret.Name == src.Name:
				if f, ok := mapped(p.Secret.Items, key); ok {
					return f, true
				}
			case p.ConfigMap != nil && src.Kind == ConfigMapSource && p.ConfigMap.Name == src.Name:
				if f, ok := mapped(p.ConfigMap.Items, key); ok {
					return f, true
				}
			}
		}
	}
	return "", false
}

// mapped applies a volume's items list. Without items every key appears
// under its own name.
func mapped(items []corev1.KeyToPath, key string) (string, bool) {
	if key == "" {
		return "", true
	}
	if len(items) == 0 {
		return key, true
	}
	for _, it := range items {
		if it.Key == key {
			return it.Path, true
		}
	}
	return "", false
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
