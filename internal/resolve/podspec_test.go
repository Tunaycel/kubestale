package resolve

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// The fixture is the e2e workloads' pods as the API server returns them
// (kubectl get pods -o json on kind v1.37), so defaulting and field names
// are the real ones.
const podsFixture = "testdata/pods-kind-v1.37.json"

func pods(t *testing.T) map[string]*corev1.Pod {
	t.Helper()
	b, err := os.ReadFile(podsFixture)
	if err != nil {
		t.Fatal(err)
	}
	var list corev1.PodList
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	out := map[string]*corev1.Pod{}
	for i := range list.Items {
		out[list.Items[i].Name] = &list.Items[i]
	}
	return out
}

var (
	appSecret = Source{Kind: SecretSource, Name: "app-secret"}
	appConfig = Source{Kind: ConfigMapSource, Name: "app-config"}
)

func TestLocate(t *testing.T) {
	ps := pods(t)
	cases := []struct {
		name, pod string
		src       Source
		key       string
		want      []Location
	}{
		{"whole Secret volume", "holder", appSecret, "password",
			[]Location{{Volume: "secret", MountPath: "/etc/secret", File: "password"}}},
		{"no key: every mount of the source", "holder", appSecret, "",
			[]Location{{Volume: "secret", MountPath: "/etc/secret"}}},
		{"subPath of the key", "subpath", appSecret, "password",
			[]Location{{Volume: "secret", MountPath: "/etc/app/password", File: "password", SubPath: true}}},
		{"items maps the key to another path", "renamed", appSecret, "password",
			[]Location{{Volume: "renamed", MountPath: "/etc/renamed", File: "db/pass"}}},
		{"ConfigMap volume and a subPath of it", "cfg-holder", appConfig, "app.yaml",
			[]Location{
				{Volume: "cfg", MountPath: "/etc/cfg", File: "app.yaml"},
				{Volume: "cfg", MountPath: "/etc/one/app.yaml", File: "app.yaml", SubPath: true},
			}},
		{"projected volume, Secret source", "projected-holder", appSecret, "password",
			[]Location{{Volume: "bundle", MountPath: "/etc/bundle", File: "password"}}},
		{"projected volume, ConfigMap source", "projected-holder", appConfig, "app.yaml",
			[]Location{{Volume: "bundle", MountPath: "/etc/bundle", File: "app.yaml"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Locate(ps[c.pod], "app", c.src, c.key)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("[%d] got %+v, want %+v", i, got[i], c.want[i])
				}
			}
		})
	}
}

func TestLocateErrors(t *testing.T) {
	ps := pods(t)
	cases := []struct {
		name, pod, container string
		src                  Source
		key, want            string
	}{
		{"unknown container", "holder", "sidecar", appSecret, "password", `no container "sidecar"`},
		{"source not in the pod", "holder", "app", Source{Kind: SecretSource, Name: "other"}, "", "no volume"},
		{"Secret name used as a ConfigMap", "holder", "app", Source{Kind: ConfigMapSource, Name: "app-secret"}, "", "no volume"},
		{"key left out by items", "renamed", "app", appSecret, "username", `key "username"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Locate(ps[c.pod], c.container, c.src, c.key)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want it to mention %q", err, c.want)
			}
		})
	}
}

func TestLocateSubPathExpr(t *testing.T) {
	p := pods(t)["subpath"].DeepCopy()
	p.Spec.Containers[0].VolumeMounts[0].SubPath = ""
	p.Spec.Containers[0].VolumeMounts[0].SubPathExpr = "$(POD_NAME)"
	if _, err := Locate(p, "app", appSecret, "password"); err == nil || !strings.Contains(err.Error(), "subPathExpr") {
		t.Fatalf("err %v", err)
	}
}

func envPod() *corev1.Pod {
	return &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{
		Name: "app",
		Env: []corev1.EnvVar{
			{Name: "DB_PASS", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "app-secret"}, Key: "password"}}},
			{Name: "DB_USER", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "app-secret"}, Key: "user"}}},
			{Name: "MODE", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "app-secret"}, Key: "password"}}},
			{Name: "PLAIN", Value: "x"},
			{Name: "CFG_MODE", Value: "fixed"},
		},
		EnvFrom: []corev1.EnvFromSource{
			{Prefix: "CFG_", ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "app-config"}}},
		},
	}, {
		Name: "other",
		Env: []corev1.EnvVar{{Name: "OTHER", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "app-secret"}, Key: "password"}}}},
	}}}}
}

// B3: a key the container takes from the environment never changes in it.
func TestEnvUses(t *testing.T) {
	p := envPod()
	cases := []struct {
		name string
		src  Source
		key  string
		want string
	}{
		{"secretKeyRef for the key", appSecret, "password", "DB_PASS"},
		{"any key of the Secret", appSecret, "", "DB_PASS,DB_USER"},
		{"a key no env takes", appSecret, "token", ""},
		{"envFrom names the prefixed key", appConfig, "app.yaml", "CFG_app.yaml"},
		{"envFrom of any key", appConfig, "", "envFrom CFG_*"},
		{"explicit env overrides envFrom", appConfig, "MODE", ""},
		{"same name, other kind", Source{Kind: ConfigMapSource, Name: "app-secret"}, "password", "MODE"},
	}
	for _, c := range cases {
		got := strings.Join(EnvUses(p, "app", c.src, c.key), ",")
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestLocateNotProjected(t *testing.T) {
	_, err := Locate(envPod(), "app", appSecret, "password")
	if !errors.Is(err, ErrNotProjected) {
		t.Fatalf("got %v, want ErrNotProjected", err)
	}
}
