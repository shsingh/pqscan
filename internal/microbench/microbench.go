// Package microbench measures the engine's throughput claims so the M0
// report's SLO cells are measured facts (spec [§7.1](https://github.com/shsingh/pqscan/blob/main/docs/spec.md#71-model-first-where-time-actually-goes) latency model, [§7.8](https://github.com/shsingh/pqscan/blob/main/docs/spec.md#78-benchmarks-and-slos-ci-enforced)
// SLOs; PQ-07).
package microbench

// Decomposition breaks one handshake's wall time into the model's terms
// (spec [§7.1](https://github.com/shsingh/pqscan/blob/main/docs/spec.md#71-model-first-where-time-actually-goes)): connect (1 RTT + kernel) and handshake (TLS flight; the
// server compute lives inside it).
type Decomposition struct {
	ConnectMs   float64
	HandshakeMs float64
	TotalMs     float64 // connect + handshake
}

// Results aggregates one measured run.
type Results struct {
	Targets        string
	Attempted      int
	Negotiated     int
	Decompositions []Decomposition
	ElapsedTotalS  float64
}
