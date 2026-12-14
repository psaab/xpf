package tailscale

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// SwarmConfig configures a multi-peer fleet fairness benchmark (`tsswarm`, #19578).
type SwarmConfig struct {
	ControlURL    string
	TargetAddr    string
	Nodes         int
	Prefix        string
	Duration      time.Duration
	UpConcurrency int
	PayloadBytes  int
	AuthKey       string
}

// SwarmNodeResult holds one virtual tailnet client's measured throughput.
type SwarmNodeResult struct {
	Hostname    string  `json:"hostname"`
	TailnetAddr string  `json:"tailnet_addr"`
	BytesSent   uint64  `json:"bytes_sent"`
	Gbps        float64 `json:"gbps"`
}

// SwarmResult aggregates throughput and fairness spread across all swarm peers.
type SwarmResult struct {
	Nodes         int               `json:"nodes"`
	DurationSec   float64           `json:"duration_sec"`
	AggregateGbps float64           `json:"aggregate_gbps"`
	SlowestGbps   float64           `json:"slowest_gbps"`
	MedianGbps    float64           `json:"median_gbps"`
	FastestGbps   float64           `json:"fastest_gbps"`
	Spread        float64           `json:"spread"`
	PerNode       []SwarmNodeResult `json:"per_node"`
}

// MarshalJSON encodes SwarmResult safely even when Spread is non-finite (+Inf/NaN),
// emitting JSON null for undefined spread instead of failing encoding/json (#19623).
func (r SwarmResult) MarshalJSON() ([]byte, error) {
	type wire struct {
		Nodes         int               `json:"nodes"`
		DurationSec   float64           `json:"duration_sec"`
		AggregateGbps float64           `json:"aggregate_gbps"`
		SlowestGbps   float64           `json:"slowest_gbps"`
		MedianGbps    float64           `json:"median_gbps"`
		FastestGbps   float64           `json:"fastest_gbps"`
		Spread        *float64          `json:"spread"`
		PerNode       []SwarmNodeResult `json:"per_node"`
	}
	w := wire{
		Nodes:         r.Nodes,
		DurationSec:   r.DurationSec,
		AggregateGbps: r.AggregateGbps,
		SlowestGbps:   r.SlowestGbps,
		MedianGbps:    r.MedianGbps,
		FastestGbps:   r.FastestGbps,
		PerNode:       r.PerNode,
	}
	if !math.IsInf(r.Spread, 0) && !math.IsNaN(r.Spread) {
		s := r.Spread
		w.Spread = &s
	}
	return json.Marshal(w)
}

// RunCountingSink runs a minimal byte-counting TCP sink (deliberately avoiding
// iperf3 proxy/buffer artifacts, mirroring ../teraplane/cmd/tsswarm).
// stop() closes the listener AND all active accepted connections and stops the
// context-watcher goroutine cleanly without leaking goroutines or hanging.
func RunCountingSink(ctx context.Context, listenAddr string) (addr string, totalBytes *atomic.Uint64, closeFn func(), err error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", nil, nil, err
	}
	counter := &atomic.Uint64{}
	var (
		mu     sync.Mutex
		closed bool
		conns  = make(map[net.Conn]struct{})
		wg     sync.WaitGroup
		doneCh = make(chan struct{})
		once   sync.Once
	)

	closeAll := func() {
		mu.Lock()
		closed = true
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		_ = ln.Close()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = conn.Close()
				return
			}
			conns[conn] = struct{}{}
			mu.Unlock()

			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
					_ = c.Close()
				}()
				buf := make([]byte, 64*1024)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						counter.Add(uint64(n))
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-ctx.Done():
			closeAll()
		case <-doneCh:
		}
	}()

	stop := func() {
		once.Do(func() {
			close(doneCh)
			closeAll()
		})
		watchWG.Wait()
		wg.Wait()
	}
	return ln.Addr().String(), counter, stop, nil
}

// RunSwarm brings up cfg.Nodes ephemeral tailnet peers against cfg.ControlURL,
// establishes encrypted AEAD peer sessions, pre-dials cfg.TargetAddr before the
// clock starts, streams concurrently for cfg.Duration, and reports aggregate
// throughput plus slowest/median/fastest fairness spread.
//
// Every node MUST come up or the run aborts (fail-closed fairness contract),
// deregistering every partially registered node with a bounded cleanup context.
func RunSwarm(ctx context.Context, cfg SwarmConfig) (*SwarmResult, error) {
	if cfg.Nodes <= 0 {
		cfg.Nodes = 20
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "swarm"
	}
	if cfg.Duration <= 0 {
		cfg.Duration = 2 * time.Second
	}
	if cfg.UpConcurrency <= 0 {
		cfg.UpConcurrency = 8
	}
	if cfg.PayloadBytes <= 0 {
		cfg.PayloadBytes = 1280
	}

	// Self-contained offline mode when no external control URL is supplied.
	var localCtrl *LocalControlServer
	controlURL := cfg.ControlURL
	if controlURL == "" {
		localCtrl = NewLocalControlServer(cfg.AuthKey)
		defer localCtrl.Close()
		controlURL = localCtrl.URL()
	}

	targetAddr := cfg.TargetAddr
	if targetAddr == "" {
		addr, _, stopSink, err := RunCountingSink(ctx, "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("tsswarm start sink: %w", err)
		}
		defer stopSink()
		targetAddr = addr
	}

	// Bring up router peer first so every swarm node gets a real WireGuard peer key.
	routerPriv, routerPub, err := GenerateKeypair()
	if err != nil {
		return nil, err
	}
	defer routerPriv.Zero()
	client := NewHTTPControlClient(controlURL)
	if _, err := client.Register(ctx, RegisterRequest{
		Hostname:     cfg.Prefix + "-router",
		PublicKeyHex: routerPub.Hex(),
		AuthKey:      cfg.AuthKey,
		Ephemeral:    true,
	}); err != nil {
		return nil, fmt.Errorf("tsswarm register router: %w", err)
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = client.Deregister(cctx, routerPub.Hex())
		ccancel()
	}()

	type livePeer struct {
		hostname   string
		addr       string
		pub        Key
		registered bool
		sendKey    Key
		conn       net.Conn
		bytes      atomic.Uint64
	}

	peers := make([]*livePeer, cfg.Nodes)
	sem := make(chan struct{}, cfg.UpConcurrency)
	var upWG sync.WaitGroup
	var upErrMu sync.Mutex
	var firstErr error

	for i := range cfg.Nodes {
		upWG.Add(1)
		go func(idx int) {
			defer upWG.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			priv, pub, err := GenerateKeypair()
			if err != nil {
				recordErr(&upErrMu, &firstErr, err)
				return
			}
			defer priv.Zero()
			hostname := fmt.Sprintf("%s-%d", cfg.Prefix, idx)
			resp, err := client.Register(ctx, RegisterRequest{
				Hostname:     hostname,
				PublicKeyHex: pub.Hex(),
				AuthKey:      cfg.AuthKey,
				Ephemeral:    true,
			})
			if err != nil {
				recordErr(&upErrMu, &firstErr, fmt.Errorf("node %s register: %w", hostname, err))
				return
			}
			lp := &livePeer{
				hostname:   hostname,
				pub:        pub,
				registered: true,
			}
			// Record immediately after registration so cleanup deregisters even
			// if key derivation or DialContext fails!
			peers[idx] = lp

			sendKey, recvKey, _, _, _, err := DerivePairSessionKeys(priv, pub, routerPub)
			recvKey.Zero()
			if err != nil {
				recordErr(&upErrMu, &firstErr, err)
				return
			}
			// Pre-dial target BEFORE starting measurement clock.
			conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", targetAddr)
			if err != nil {
				sendKey.Zero()
				recordErr(&upErrMu, &firstErr, fmt.Errorf("node %s dial %s: %w", hostname, targetAddr, err))
				return
			}
			tailnetIP := ""
			if len(resp.Self.TailnetIPs) > 0 {
				tailnetIP = resp.Self.TailnetIPs[0].String()
			}
			lp.addr = tailnetIP
			lp.sendKey = sendKey
			lp.conn = conn
		}(i)
	}
	upWG.Wait()

	cleanupPeers := func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		for _, p := range peers {
			if p == nil {
				continue
			}
			p.sendKey.Zero()
			if p.conn != nil {
				_ = p.conn.Close()
			}
			if p.registered {
				_ = client.Deregister(cctx, p.pub.Hex())
			}
		}
	}
	defer cleanupPeers()

	if firstErr != nil {
		return nil, fmt.Errorf("tsswarm aborted (every node must come up): %w", firstErr)
	}

	// Start barrier so all N peers initialize AEAD before the clock starts and
	// stream concurrently over the exact same window. Any unexpected stream exit
	// (AEAD error, premature EOF, permanent write failure) cancels the run and
	// fails closed rather than publishing a fabricated fairness report (#19622).
	startBarrier := make(chan struct{})
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	var (
		readyWG         sync.WaitGroup
		streamWG        sync.WaitGroup
		streamErrMu     sync.Mutex
		streamErr       error
		deadlineExpired atomic.Bool
	)
	for _, p := range peers {
		readyWG.Add(1)
		streamWG.Add(1)
		go func(lp *livePeer) {
			defer streamWG.Done()
			aead, err := chacha20poly1305.New(lp.sendKey[:])
			if err != nil {
				recordErr(&streamErrMu, &streamErr, fmt.Errorf("node %s aead init: %w", lp.hostname, err))
				cancelStream()
				readyWG.Done()
				return
			}
			plain := make([]byte, cfg.PayloadBytes)
			var nonce [chacha20poly1305.NonceSize]byte
			out := make([]byte, 0, cfg.PayloadBytes+aead.Overhead())
			var seq uint64

			readyWG.Done()
			<-startBarrier
			for {
				select {
				case <-streamCtx.Done():
					return
				default:
				}
				seq++
				binary.LittleEndian.PutUint64(nonce[4:12], seq)
				ct := aead.Seal(out[:0], nonce[:], plain, nil)
				_ = lp.conn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
				n, err := lp.conn.Write(ct)
				if n > 0 {
					lp.bytes.Add(uint64(n))
				}
				if err != nil {
					if deadlineExpired.Load() || ctx.Err() != nil {
						return
					}
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					if streamCtx.Err() != nil {
						return
					}
					recordErr(&streamErrMu, &streamErr, fmt.Errorf("node %s stream write: %w", lp.hostname, err))
					cancelStream()
					return
				}
			}
		}(p)
	}

	readyWG.Wait()
	if streamErr != nil {
		close(startBarrier)
		streamWG.Wait()
		return nil, fmt.Errorf("tsswarm aborted (stream init failed): %w", streamErr)
	}

	timer := time.AfterFunc(cfg.Duration, func() {
		deadlineExpired.Store(true)
		cancelStream()
	})
	defer timer.Stop()

	t0 := time.Now()
	close(startBarrier)
	streamWG.Wait()
	elapsed := time.Since(t0).Seconds()
	if elapsed <= 0 {
		elapsed = 1e-6
	}
	if streamErr != nil {
		return nil, fmt.Errorf("tsswarm aborted (incomplete stream): %w", streamErr)
	}
	if !deadlineExpired.Load() && ctx.Err() != nil {
		return nil, fmt.Errorf("tsswarm aborted: %w", ctx.Err())
	}

	perNode := make([]SwarmNodeResult, 0, len(peers))
	rates := make([]float64, 0, len(peers))
	var aggGbps float64
	for _, p := range peers {
		sent := p.bytes.Load()
		if sent == 0 {
			return nil, fmt.Errorf("tsswarm aborted (unmeasurable run): node %s sent 0 bytes", p.hostname)
		}
		gbps := (float64(sent) * 8.0) / (elapsed * 1e9)
		aggGbps += gbps
		rates = append(rates, gbps)
		perNode = append(perNode, SwarmNodeResult{
			Hostname:    p.hostname,
			TailnetAddr: p.addr,
			BytesSent:   sent,
			Gbps:        gbps,
		})
	}
	sort.Float64s(rates)
	slowest := rates[0]
	fastest := rates[len(rates)-1]
	median := rates[len(rates)/2]
	if len(rates)%2 == 0 {
		median = (rates[len(rates)/2-1] + rates[len(rates)/2]) / 2.0
	}
	spread := math.Inf(1)
	if slowest > 0 {
		spread = fastest / slowest
	}

	return &SwarmResult{
		Nodes:         len(peers),
		DurationSec:   elapsed,
		AggregateGbps: aggGbps,
		SlowestGbps:   slowest,
		MedianGbps:    median,
		FastestGbps:   fastest,
		Spread:        spread,
		PerNode:       perNode,
	}, nil
}

func recordErr(mu *sync.Mutex, first *error, err error) {
	mu.Lock()
	if *first == nil {
		*first = err
	}
	mu.Unlock()
}
