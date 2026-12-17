package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultInitialBackoff = 250 * time.Millisecond
	defaultMaxBackoff     = 15 * time.Second
	defaultListTimeout    = 30 * time.Second
	defaultWatchTimeoutS  = 300
	tokenCacheTTL         = 5 * time.Second

	inClusterTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	inClusterCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

var (
	errResourceVersionExpired = errors.New("k8s: resourceVersion expired (410 Gone)")
	errReconcilerStopped      = errors.New("k8s: reconciler has been stopped")
)

// ReconcileSnapshot holds one deterministically compiled Kubernetes snapshot.
type ReconcileSnapshot struct {
	Generation       uint64
	Policies         *CompiledState
	ServiceBackends  []ServiceBackendGroup
	ResourceVersions map[string]string
}

// ReconcilerStats summarizes live watcher health and reconciliation progress.
type ReconcilerStats struct {
	Running       bool              `json:"running"`
	Generations   uint64            `json:"generations"`
	Relists       uint64            `json:"relists"`
	WatchEvents   uint64            `json:"watch_events"`
	WatchErrors   uint64            `json:"watch_errors"`
	Gone410Resets uint64            `json:"gone_410_resets"`
	Namespaces    int               `json:"namespaces"`
	Pods          int               `json:"pods"`
	Services      int               `json:"services"`
	EndpointSlice int               `json:"endpoint_slices"`
	NetworkPols   int               `json:"network_policies"`
	LastRVs       map[string]string `json:"resource_versions,omitempty"`
}

// ReconcilerConfig configures the Kubernetes API list+watch reconciler.
type ReconcilerConfig struct {
	APIServer          string
	BearerToken        string
	BearerTokenFile    string
	CAFile             string
	CAData             []byte
	ClientCertFile     string
	ClientKeyFile      string
	InsecureSkipVerify bool
	NodeName           string
	NamespaceFilter    string
	InitialBackoff     time.Duration
	MaxBackoff         time.Duration
	WatchTimeoutSec    int
	// HTTPClient overrides the transport/client for deterministic tests.
	HTTPClient      *http.Client
	OnPolicyUpdate  func(*CompiledState)
	OnServiceUpdate func([]ServiceBackendGroup)
	OnReconcile     func(ReconcileSnapshot)
}

// LoadInClusterConfig constructs a ReconcilerConfig from standard Kubernetes
// pod environment variables and service-account secret mounts. Leaves
// BearerToken empty so projected ServiceAccount tokens rotate seamlessly from
// BearerTokenFile on disk (#19808).
func LoadInClusterConfig(nodeName string) (ReconcilerConfig, error) {
	host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || port == "" {
		return ReconcilerConfig{}, errors.New("k8s: KUBERNETES_SERVICE_HOST/PORT not set")
	}
	if _, err := os.ReadFile(inClusterTokenPath); err != nil {
		return ReconcilerConfig{}, fmt.Errorf("k8s: read serviceaccount token: %w", err)
	}
	return ReconcilerConfig{
		APIServer:       "https://" + net.JoinHostPort(host, port),
		BearerTokenFile: inClusterTokenPath,
		CAFile:          inClusterCAPath,
		NodeName:        nodeName,
	}, nil
}

// Reconciler watches Namespaces, Pods, Services, EndpointSlices, and
// NetworkPolicies from the Kubernetes API server and emits deterministic
// NetworkPolicy and LB backend updates.
type Reconciler struct {
	cfg         ReconcilerConfig
	baseURL     string
	listClient  *http.Client
	watchClient *http.Client

	mu                sync.RWMutex
	namespaces        map[string]Namespace
	pods              map[string]Pod
	services          map[string]Service
	slices            map[string]EndpointSlice
	netpols           map[string]NetworkPolicy
	resourceVers      map[string]string
	lastSnapshot      ReconcileSnapshot
	policyDirty       bool
	serviceDirty      bool
	initialReconciled bool

	reconcileMu sync.Mutex
	reconcileCh chan struct{}

	tokenMu     sync.Mutex
	cachedToken string
	tokenReadAt time.Time
	tokenMod    time.Time

	runMu   sync.Mutex
	running bool
	stopped bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	generations   atomic.Uint64
	relists       atomic.Uint64
	watchEvents   atomic.Uint64
	watchErrors   atomic.Uint64
	gone410Resets atomic.Uint64
}

// NewReconciler validates cfg and builds a Kubernetes API reconciler.
func NewReconciler(cfg ReconcilerConfig) (*Reconciler, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.APIServer), "/")
	if base == "" {
		return nil, errors.New("k8s: APIServer URL is required")
	}
	if _, err := url.ParseRequestURI(base); err != nil {
		return nil, fmt.Errorf("k8s: invalid APIServer URL %q: %w", base, err)
	}
	if (cfg.ClientCertFile != "") != (cfg.ClientKeyFile != "") {
		return nil, errors.New("k8s: ClientCertFile and ClientKeyFile must both be set or both be empty")
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = defaultInitialBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = defaultMaxBackoff
	}
	if cfg.MaxBackoff < cfg.InitialBackoff {
		cfg.MaxBackoff = cfg.InitialBackoff
	}
	if cfg.WatchTimeoutSec <= 0 {
		cfg.WatchTimeoutSec = defaultWatchTimeoutS
	}

	var listClient, watchClient *http.Client
	if cfg.HTTPClient != nil {
		watchClient = cfg.HTTPClient
		lc := *cfg.HTTPClient
		if lc.Timeout == 0 {
			lc.Timeout = defaultListTimeout
		}
		listClient = &lc
	} else {
		tr, err := buildK8sTransport(cfg)
		if err != nil {
			return nil, err
		}
		listClient = &http.Client{Transport: tr, Timeout: defaultListTimeout}
		watchClient = &http.Client{Transport: tr}
	}

	return &Reconciler{
		cfg:          cfg,
		baseURL:      base,
		listClient:   listClient,
		watchClient:  watchClient,
		namespaces:   make(map[string]Namespace),
		pods:         make(map[string]Pod),
		services:     make(map[string]Service),
		slices:       make(map[string]EndpointSlice),
		netpols:      make(map[string]NetworkPolicy),
		resourceVers: make(map[string]string),
		reconcileCh:  make(chan struct{}, 1),
	}, nil
}

func buildK8sTransport(cfg ReconcilerConfig) (*http.Transport, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec // explicit operator opt-in
	}
	if len(cfg.CAData) > 0 || cfg.CAFile != "" {
		caPEM := cfg.CAData
		if len(caPEM) == 0 {
			raw, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("k8s: read CA file %q: %w", cfg.CAFile, err)
			}
			caPEM = raw
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("k8s: failed to parse CA certificate PEM")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCertFile != "" && cfg.ClientKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertFile, cfg.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("k8s: load client keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return &http.Transport{
		TLSClientConfig:       tlsCfg,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}, nil
}

type resourceKind string

const (
	kindNamespaces     resourceKind = "namespaces"
	kindPods           resourceKind = "pods"
	kindServices       resourceKind = "services"
	kindEndpointSlices resourceKind = "endpointslices"
	kindNetworkPols    resourceKind = "networkpolicies"
)

type watchTarget struct {
	kind resourceKind
	path string
}

func (r *Reconciler) targets() []watchTarget {
	ns := strings.TrimSpace(r.cfg.NamespaceFilter)
	nsPrefix := ""
	if ns != "" {
		nsPrefix = "/namespaces/" + url.PathEscape(ns)
	}
	return []watchTarget{
		{kind: kindNamespaces, path: "/api/v1/namespaces"},
		{kind: kindPods, path: "/api/v1" + nsPrefix + "/pods"},
		{kind: kindServices, path: "/api/v1" + nsPrefix + "/services"},
		{kind: kindEndpointSlices, path: "/apis/discovery.k8s.io/v1" + nsPrefix + "/endpointslices"},
		{kind: kindNetworkPols, path: "/apis/networking.k8s.io/v1" + nsPrefix + "/networkpolicies"},
	}
}

// Start launches the list+watch loops and reconciliation worker. Safe to call
// once; returns errReconcilerStopped if called after Stop().
func (r *Reconciler) Start(parent context.Context) error {
	r.runMu.Lock()
	defer r.runMu.Unlock()
	if r.stopped {
		return errReconcilerStopped
	}
	if r.running {
		return nil
	}
	ctx, cancel := context.WithCancel(parent)
	r.cancel = cancel
	r.running = true

	r.wg.Add(1)
	go r.reconcileLoop(ctx)

	for _, t := range r.targets() {
		r.wg.Add(1)
		go r.watchLoop(ctx, t)
	}
	return nil
}

// Cancel non-blockingly signals all watcher goroutines to stop.
func (r *Reconciler) Cancel() {
	r.runMu.Lock()
	cancel := r.cancel
	r.runMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Stop cancels all watcher goroutines and waits until every goroutine exits.
// Latches stopped so a subsequent Start cannot race WaitGroup reuse.
func (r *Reconciler) Stop() {
	r.runMu.Lock()
	r.stopped = true
	cancel := r.cancel
	running := r.running
	r.cancel = nil
	r.runMu.Unlock()

	if !running {
		return
	}
	if cancel != nil {
		cancel()
	}
	r.wg.Wait()

	r.runMu.Lock()
	r.running = false
	r.runMu.Unlock()
}

// SyncOnce performs one synchronous full list across all five Kubernetes
// resource types and immediately runs one deterministic reconciliation pass.
func (r *Reconciler) SyncOnce(ctx context.Context) (ReconcileSnapshot, error) {
	for _, t := range r.targets() {
		if _, err := r.listResource(ctx, t); err != nil {
			return ReconcileSnapshot{}, err
		}
	}
	return r.reconcileNow(true), nil
}

// Snapshot returns the most recently compiled ReconcileSnapshot.
func (r *Reconciler) Snapshot() ReconcileSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastSnapshot
}

// Stats returns live watcher and store counters.
func (r *Reconciler) Stats() ReconcilerStats {
	r.runMu.Lock()
	running := r.running
	r.runMu.Unlock()

	r.mu.RLock()
	rvs := make(map[string]string, len(r.resourceVers))
	for k, v := range r.resourceVers {
		rvs[k] = v
	}
	st := ReconcilerStats{
		Running:       running,
		Generations:   r.generations.Load(),
		Relists:       r.relists.Load(),
		WatchEvents:   r.watchEvents.Load(),
		WatchErrors:   r.watchErrors.Load(),
		Gone410Resets: r.gone410Resets.Load(),
		Namespaces:    len(r.namespaces),
		Pods:          len(r.pods),
		Services:      len(r.services),
		EndpointSlice: len(r.slices),
		NetworkPols:   len(r.netpols),
		LastRVs:       rvs,
	}
	r.mu.RUnlock()
	return st
}

func (r *Reconciler) triggerReconcile() {
	select {
	case r.reconcileCh <- struct{}{}:
	default:
	}
}

func (r *Reconciler) reconcileLoop(ctx context.Context) {
	defer r.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.reconcileCh:
			r.reconcileNow(false)
		}
	}
}

func (r *Reconciler) reconcileNow(forceAll bool) ReconcileSnapshot {
	r.reconcileMu.Lock()
	defer r.reconcileMu.Unlock()

	r.mu.Lock()
	runPolicy := forceAll || !r.initialReconciled || r.policyDirty
	runService := forceAll || !r.initialReconciled || r.serviceDirty
	if !runPolicy && !runService {
		snap := r.lastSnapshot
		r.mu.Unlock()
		return snap
	}
	var nss []Namespace
	var pods []Pod
	var pols []NetworkPolicy
	if runPolicy {
		nss = make([]Namespace, 0, len(r.namespaces))
		for _, ns := range r.namespaces {
			nss = append(nss, ns)
		}
		pods = make([]Pod, 0, len(r.pods))
		for _, p := range r.pods {
			pods = append(pods, p)
		}
		pols = make([]NetworkPolicy, 0, len(r.netpols))
		for _, np := range r.netpols {
			pols = append(pols, np)
		}
		r.policyDirty = false
	}
	var svcs []Service
	var slices []EndpointSlice
	if runService {
		svcs = make([]Service, 0, len(r.services))
		for _, s := range r.services {
			svcs = append(svcs, s)
		}
		slices = make([]EndpointSlice, 0, len(r.slices))
		for _, es := range r.slices {
			slices = append(slices, es)
		}
		r.serviceDirty = false
	}
	r.initialReconciled = true
	prevSnap := r.lastSnapshot
	rvs := make(map[string]string, len(r.resourceVers))
	for k, v := range r.resourceVers {
		rvs[k] = v
	}
	r.mu.Unlock()

	compiled := prevSnap.Policies
	if runPolicy {
		compiled = CompileNetworkPolicies(pols, pods, nss, r.cfg.NodeName)
	}
	backends := prevSnap.ServiceBackends
	if runService {
		backends = CompileServiceBackends(svcs, slices)
	}
	gen := r.generations.Add(1)
	snap := ReconcileSnapshot{
		Generation:       gen,
		Policies:         compiled,
		ServiceBackends:  backends,
		ResourceVersions: rvs,
	}

	r.mu.Lock()
	r.lastSnapshot = snap
	r.mu.Unlock()

	if runPolicy && r.cfg.OnPolicyUpdate != nil {
		r.cfg.OnPolicyUpdate(compiled)
	}
	if runService && r.cfg.OnServiceUpdate != nil {
		r.cfg.OnServiceUpdate(backends)
	}
	if r.cfg.OnReconcile != nil {
		r.cfg.OnReconcile(snap)
	}
	return snap
}

func (r *Reconciler) watchLoop(ctx context.Context, target watchTarget) {
	defer r.wg.Done()
	backoff := r.cfg.InitialBackoff
	rv := ""

	for {
		if ctx.Err() != nil {
			return
		}
		if rv == "" {
			nextRV, err := r.listResource(ctx, target)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				r.watchErrors.Add(1)
				slog.Warn("k8s: list failed; backing off", "resource", target.kind, "err", err, "backoff", backoff)
				if !sleepContext(ctx, backoff) {
					return
				}
				backoff = minDuration(backoff*2, r.cfg.MaxBackoff)
				continue
			}
			rv = nextRV
			backoff = r.cfg.InitialBackoff
			r.triggerReconcile()
		}

		started := time.Now()
		nextRV, err := r.watchResource(ctx, target, rv)
		if nextRV != "" {
			rv = nextRV
		}
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errResourceVersionExpired) {
			r.gone410Resets.Add(1)
			slog.Info("k8s: watch resourceVersion expired (410 Gone); relisting", "resource", target.kind)
			rv = ""
			backoff = r.cfg.InitialBackoff
			continue
		}
		if err != nil {
			r.watchErrors.Add(1)
			slog.Warn("k8s: watch stream interrupted; retrying", "resource", target.kind, "rv", rv, "err", err, "backoff", backoff)
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, r.cfg.MaxBackoff)
			continue
		}
		// Guard against tight CPU loops when a server immediately returns EOF.
		if time.Since(started) < time.Second {
			if !sleepContext(ctx, backoff) {
				return
			}
			backoff = minDuration(backoff*2, r.cfg.MaxBackoff)
		} else {
			backoff = r.cfg.InitialBackoff
		}
	}
}

// authToken prefers BearerTokenFile (reloading when file ModTime or TTL
// expires so projected ServiceAccount tokens rotate seamlessly) and falls back
// to static BearerToken (#19808).
func (r *Reconciler) authToken() string {
	if r.cfg.BearerTokenFile != "" {
		r.tokenMu.Lock()
		defer r.tokenMu.Unlock()
		now := time.Now()
		fi, statErr := os.Stat(r.cfg.BearerTokenFile)
		if statErr == nil {
			if r.cachedToken != "" && fi.ModTime().Equal(r.tokenMod) && now.Sub(r.tokenReadAt) < tokenCacheTTL {
				return r.cachedToken
			}
			if raw, err := os.ReadFile(r.cfg.BearerTokenFile); err == nil {
				r.cachedToken = strings.TrimSpace(string(raw))
				r.tokenMod = fi.ModTime()
				r.tokenReadAt = now
				if r.cachedToken != "" {
					return r.cachedToken
				}
			}
		}
		if r.cachedToken != "" {
			return r.cachedToken
		}
	}
	return r.cfg.BearerToken
}

func (r *Reconciler) newRequest(ctx context.Context, rawURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if tok := r.authToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	return req, nil
}

func (r *Reconciler) listResource(ctx context.Context, target watchTarget) (string, error) {
	req, err := r.newRequest(ctx, r.baseURL+target.path)
	if err != nil {
		return "", err
	}
	resp, err := r.listClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusGone {
		return "", errResourceVersionExpired
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("k8s list %s returned HTTP %d: %s", target.path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var env k8sListEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return "", fmt.Errorf("k8s decode list %s: %w", target.path, err)
	}
	if err := r.replaceKind(target.kind, env.Items, env.Metadata.ResourceVersion); err != nil {
		return "", err
	}
	r.relists.Add(1)
	return env.Metadata.ResourceVersion, nil
}

func (r *Reconciler) watchResource(ctx context.Context, target watchTarget, rv string) (string, error) {
	q := url.Values{}
	q.Set("watch", "true")
	q.Set("allowWatchBookmarks", "true")
	q.Set("timeoutSeconds", strconv.Itoa(r.cfg.WatchTimeoutSec))
	if rv != "" {
		q.Set("resourceVersion", rv)
	}
	req, err := r.newRequest(ctx, r.baseURL+target.path+"?"+q.Encode())
	if err != nil {
		return rv, err
	}
	resp, err := r.watchClient.Do(req)
	if err != nil {
		return rv, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusGone {
		return rv, errResourceVersionExpired
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return rv, fmt.Errorf("k8s watch %s returned HTTP %d: %s", target.path, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	dec := json.NewDecoder(resp.Body)
	curRV := rv
	for {
		var ev k8sWatchEvent
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) {
				return curRV, nil
			}
			return curRV, err
		}
		if ev.Type == "ERROR" {
			var st k8sStatusObject
			_ = json.Unmarshal(ev.Object, &st)
			if st.Code == http.StatusGone || strings.EqualFold(st.Reason, "Expired") {
				return curRV, errResourceVersionExpired
			}
			return curRV, fmt.Errorf("k8s watch %s error status=%d reason=%s msg=%s", target.kind, st.Code, st.Reason, st.Message)
		}
		nextRV, mutated, err := r.applyWatchEvent(target.kind, ev.Type, ev.Object)
		if err != nil {
			slog.Warn("k8s: ignoring malformed watch object", "resource", target.kind, "type", ev.Type, "err", err)
			continue
		}
		if nextRV != "" {
			curRV = nextRV
		}
		r.watchEvents.Add(1)
		if mutated {
			r.triggerReconcile()
		}
	}
}

func (r *Reconciler) replaceKind(kind resourceKind, items []json.RawMessage, rv string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch kind {
	case kindNamespaces:
		next := make(map[string]Namespace, len(items))
		for _, raw := range items {
			ns, _, err := decodeK8sNamespace(raw)
			if err != nil {
				return err
			}
			next[ns.Name] = ns
		}
		r.namespaces = next
		r.policyDirty = true
	case kindPods:
		next := make(map[string]Pod, len(items))
		for _, raw := range items {
			pod, _, err := decodeK8sPod(raw)
			if err != nil {
				return err
			}
			next[namespacedKey(pod.Namespace, pod.Name)] = pod
		}
		r.pods = next
		r.policyDirty = true
	case kindServices:
		next := make(map[string]Service, len(items))
		for _, raw := range items {
			svc, _, err := decodeK8sService(raw)
			if err != nil {
				return err
			}
			next[namespacedKey(svc.Namespace, svc.Name)] = svc
		}
		r.services = next
		r.serviceDirty = true
	case kindEndpointSlices:
		next := make(map[string]EndpointSlice, len(items))
		for _, raw := range items {
			es, _, err := decodeK8sEndpointSlice(raw)
			if err != nil {
				return err
			}
			next[namespacedKey(es.Namespace, es.Name)] = es
		}
		r.slices = next
		r.serviceDirty = true
	case kindNetworkPols:
		next := make(map[string]NetworkPolicy, len(items))
		for _, raw := range items {
			np, _, err := decodeK8sNetworkPolicy(raw)
			if err != nil {
				return err
			}
			next[namespacedKey(np.Namespace, np.Name)] = np
		}
		r.netpols = next
		r.policyDirty = true
	}
	if rv != "" {
		r.resourceVers[string(kind)] = rv
	}
	return nil
}

func (r *Reconciler) applyWatchEvent(kind resourceKind, evType string, raw json.RawMessage) (rv string, mutated bool, err error) {
	if evType == "BOOKMARK" {
		var metaWrap struct {
			Metadata k8sObjectMeta `json:"metadata"`
		}
		if err := json.Unmarshal(raw, &metaWrap); err != nil {
			return "", false, err
		}
		if metaWrap.Metadata.ResourceVersion != "" {
			r.mu.Lock()
			r.resourceVers[string(kind)] = metaWrap.Metadata.ResourceVersion
			r.mu.Unlock()
		}
		return metaWrap.Metadata.ResourceVersion, false, nil
	}

	deleted := evType == "DELETED"
	r.mu.Lock()
	defer r.mu.Unlock()

	switch kind {
	case kindNamespaces:
		ns, objRV, err := decodeK8sNamespace(raw)
		if err != nil {
			return "", false, err
		}
		if deleted {
			delete(r.namespaces, ns.Name)
		} else {
			r.namespaces[ns.Name] = ns
		}
		r.policyDirty = true
		rv = objRV
	case kindPods:
		pod, objRV, err := decodeK8sPod(raw)
		if err != nil {
			return "", false, err
		}
		key := namespacedKey(pod.Namespace, pod.Name)
		if deleted {
			delete(r.pods, key)
		} else {
			r.pods[key] = pod
		}
		r.policyDirty = true
		rv = objRV
	case kindServices:
		svc, objRV, err := decodeK8sService(raw)
		if err != nil {
			return "", false, err
		}
		key := namespacedKey(svc.Namespace, svc.Name)
		if deleted {
			delete(r.services, key)
		} else {
			r.services[key] = svc
		}
		r.serviceDirty = true
		rv = objRV
	case kindEndpointSlices:
		es, objRV, err := decodeK8sEndpointSlice(raw)
		if err != nil {
			return "", false, err
		}
		key := namespacedKey(es.Namespace, es.Name)
		if deleted {
			delete(r.slices, key)
		} else {
			r.slices[key] = es
		}
		r.serviceDirty = true
		rv = objRV
	case kindNetworkPols:
		np, objRV, err := decodeK8sNetworkPolicy(raw)
		if err != nil {
			return "", false, err
		}
		key := namespacedKey(np.Namespace, np.Name)
		if deleted {
			delete(r.netpols, key)
		} else {
			r.netpols[key] = np
		}
		r.policyDirty = true
		rv = objRV
	default:
		return "", false, fmt.Errorf("unknown resource kind %q", kind)
	}
	if rv != "" {
		r.resourceVers[string(kind)] = rv
	}
	return rv, true, nil
}

func namespacedKey(ns, name string) string {
	return ns + "/" + name
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
