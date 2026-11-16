package resolve

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// API reads pod specs and Secret or ConfigMap objects from the API server.
//
// Permissions: get on pods; get on secrets and configmaps only to report
// immutability. Reading a Secret transfers its data to kubestale, which
// discards it; without that permission immutability is reported unknown.
type API struct {
	c kubernetes.Interface
}

// NewAPI builds a client from the in-cluster service account when running
// in a pod, otherwise from kubeconfig (the KUBECONFIG rules, or path) and
// the named context.
func NewAPI(kubeconfig, context string) (*API, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules,
		&clientcmd.ConfigOverrides{CurrentContext: context}).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("Kubernetes client config: %w", err)
	}
	cfg.UserAgent = "kubestale"
	c, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("Kubernetes client: %w", err)
	}
	return &API{c: c}, nil
}

// Pod reads the pod's spec.
func (a *API) Pod(ctx context.Context, namespace, name string) (*corev1.Pod, error) {
	p, err := a.c.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get pod %s/%s: %w", namespace, name, err)
	}
	return p, nil
}

// Immutability is what the API server says about a source's immutable flag.
type Immutability int

const (
	Mutable Immutability = iota
	Immutable
	// ImmutabilityUnknown: no permission to read the object.
	ImmutabilityUnknown
)

// Immutable reads the source's immutable flag. A missing permission is not
// an error: the flag is reported unknown and the run goes on, since an
// immutable volume that is never rotated cannot produce a negative verdict.
func (a *API) Immutable(ctx context.Context, namespace string, src Source) (Immutability, error) {
	var flag *bool
	var err error
	switch src.Kind {
	case SecretSource:
		var s *corev1.Secret
		if s, err = a.c.CoreV1().Secrets(namespace).Get(ctx, src.Name, metav1.GetOptions{}); err == nil {
			flag = s.Immutable
		}
	case ConfigMapSource:
		var c *corev1.ConfigMap
		if c, err = a.c.CoreV1().ConfigMaps(namespace).Get(ctx, src.Name, metav1.GetOptions{}); err == nil {
			flag = c.Immutable
		}
	default:
		return ImmutabilityUnknown, fmt.Errorf("unknown source kind %q", src.Kind)
	}
	switch {
	case apierrors.IsForbidden(err):
		return ImmutabilityUnknown, nil
	case err != nil:
		return ImmutabilityUnknown, fmt.Errorf("get %s: %w", src, err)
	case flag != nil && *flag:
		return Immutable, nil
	}
	return Mutable, nil
}
