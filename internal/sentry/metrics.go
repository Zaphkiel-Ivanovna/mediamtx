package sentry

import (
	"sync"

	"github.com/getsentry/sentry-go"
)

// Metrics provides Sentry metrics functionality.
// Note: Sentry Go SDK has limited metrics support compared to other SDKs.
// We use tags and context to track key metrics.

var (
	metricsLock sync.RWMutex
	counters    = make(map[string]int64)
	gauges      = make(map[string]float64)
)

// IncrementCounter increments a counter metric.
func IncrementCounter(name string, value int64, tags map[string]string) {
	if !enabled {
		return
	}

	metricsLock.Lock()
	counters[name] += value
	currentValue := counters[name]
	metricsLock.Unlock()

	sentry.ConfigureScope(func(scope *sentry.Scope) {
		scope.SetExtra("counter_"+name, currentValue)
		for k, v := range tags {
			scope.SetTag(k, v)
		}
	})
}

// SetGauge sets a gauge metric value.
func SetGauge(name string, value float64, tags map[string]string) {
	if !enabled {
		return
	}

	metricsLock.Lock()
	gauges[name] = value
	metricsLock.Unlock()

	sentry.ConfigureScope(func(scope *sentry.Scope) {
		scope.SetExtra("gauge_"+name, value)
		for k, v := range tags {
			scope.SetTag(k, v)
		}
	})
}

// RecordDistribution records a distribution metric (timing, size, etc).
func RecordDistribution(name string, value float64, unit string, tags map[string]string) {
	if !enabled {
		return
	}

	sentry.ConfigureScope(func(scope *sentry.Scope) {
		scope.SetExtra("dist_"+name, value)
		scope.SetExtra("dist_"+name+"_unit", unit)
		for k, v := range tags {
			scope.SetTag(k, v)
		}
	})
}

// Connection metrics

// IncrementConnections increments the total connections counter.
func IncrementConnections(protocol string) {
	IncrementCounter("mediamtx.connections.total", 1, map[string]string{
		"protocol": protocol,
	})
}

// SetActiveConnections sets the active connections gauge.
func SetActiveConnections(protocol string, count int64) {
	SetGauge("mediamtx.connections.active", float64(count), map[string]string{
		"protocol": protocol,
	})
}

// Stream metrics

// SetActiveStreams sets the active streams gauge.
func SetActiveStreams(count int64) {
	SetGauge("mediamtx.streams.active", float64(count), nil)
}

// SetActiveReaders sets the active readers gauge for a path.
func SetActiveReaders(path string, count int64) {
	SetGauge("mediamtx.readers.active", float64(count), map[string]string{
		"path": path,
	})
}

// Performance metrics

// RecordFrameLatency records frame processing latency.
func RecordFrameLatency(codec string, latencyMs float64) {
	RecordDistribution("mediamtx.frame.latency_ms", latencyMs, "millisecond", map[string]string{
		"codec": codec,
	})
}

// RecordHandshakeDuration records handshake duration.
func RecordHandshakeDuration(protocol string, durationMs float64) {
	RecordDistribution("mediamtx.handshake.duration_ms", durationMs, "millisecond", map[string]string{
		"protocol": protocol,
	})
}

// Error metrics

// IncrementErrors increments the error counter.
func IncrementErrors(category string) {
	IncrementCounter("mediamtx.errors", 1, map[string]string{
		"category": category,
	})
}

// GetCounterValue returns the current value of a counter (for testing/debugging).
func GetCounterValue(name string) int64 {
	metricsLock.RLock()
	defer metricsLock.RUnlock()
	return counters[name]
}

// GetGaugeValue returns the current value of a gauge (for testing/debugging).
func GetGaugeValue(name string) float64 {
	metricsLock.RLock()
	defer metricsLock.RUnlock()
	return gauges[name]
}

// ResetMetrics resets all metrics (for testing).
func ResetMetrics() {
	metricsLock.Lock()
	defer metricsLock.Unlock()
	counters = make(map[string]int64)
	gauges = make(map[string]float64)
}
