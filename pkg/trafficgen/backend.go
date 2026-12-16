// Package trafficgen provides a self-validating multi-backend packet generator
// and sink for reproducible dataplane throughput, drop-rate (NDR/PDR), and
// latency verification.
package trafficgen

// TxBackend transmits pre-built Ethernet frames. SendBatch sends as many frames
// as the underlying ring/socket accepts right now and returns the count sent
// (0 = transient backpressure; caller retries). A non-nil error indicates a
// permanent backend failure and stops the generator loop.
type TxBackend interface {
	SendBatch(frames [][]byte) (int, error)
	Close() error
}

// RxBackend receives frames. Recv invokes fn once per received frame and returns
// the number delivered (0 = idle/timeout). A non-nil error indicates a permanent
// backend failure (partial counts delivered before the failure are preserved) and
// stops the sink loop. The frame slice passed to fn is only valid for the
// duration of fn. rxNanos is the frame arrival timestamp in unix nanoseconds, or
// 0 if the backend cannot provide one.
type RxBackend interface {
	Recv(fn func(frame []byte, rxNanos int64)) (int, error)
	Close() error
}

// RxDropReporter is an optional interface implemented by receive backends
// (such as AFPacketBackend) that can report kernel/socket receive-queue
// overflow drops (#20149). DrainRxDrops returns drops accumulated since the
// previous call and resets the backend's delta counter.
type RxDropReporter interface {
	DrainRxDrops() (uint64, error)
}
