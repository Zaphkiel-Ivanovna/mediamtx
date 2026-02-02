package sentry

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/getsentry/sentry-go"
)

// Transaction wraps a Sentry span representing a transaction.
type Transaction struct {
	span *sentry.Span
}

// Span wraps a Sentry span.
type Span struct {
	span *sentry.Span
}

// spanPool pools Span wrappers to reduce allocations.
var spanPool = sync.Pool{
	New: func() interface{} {
		return &Span{}
	},
}

// hotPathCounter for sampling hot path operations.
var hotPathCounter uint64

// StartTransaction starts a new transaction.
func StartTransaction(ctx context.Context, name, operation string) (context.Context, *Transaction) {
	if !enabled {
		return ctx, nil
	}

	opts := []sentry.SpanOption{
		sentry.WithOpName(operation),
	}

	span := sentry.StartTransaction(ctx, name, opts...)
	return span.Context(), &Transaction{span: span}
}

// StartTransactionWithSampling starts a transaction with custom sampling.
func StartTransactionWithSampling(ctx context.Context, name, operation string, sampled bool) (context.Context, *Transaction) {
	if !enabled {
		return ctx, nil
	}

	opts := []sentry.SpanOption{
		sentry.WithOpName(operation),
	}

	if sampled {
		opts = append(opts, sentry.WithTransactionSource(sentry.SourceCustom))
	}

	span := sentry.StartTransaction(ctx, name, opts...)
	return span.Context(), &Transaction{span: span}
}

// SetTag sets a tag on the transaction.
func (t *Transaction) SetTag(key, value string) {
	if t == nil || t.span == nil {
		return
	}
	t.span.SetTag(key, value)
}

// SetData sets data on the transaction.
func (t *Transaction) SetData(key string, value interface{}) {
	if t == nil || t.span == nil {
		return
	}
	t.span.SetData(key, value)
}

// SetStatus sets the transaction status.
func (t *Transaction) SetStatus(status sentry.SpanStatus) {
	if t == nil || t.span == nil {
		return
	}
	t.span.Status = status
}

// Finish completes the transaction.
func (t *Transaction) Finish() {
	if t == nil || t.span == nil {
		return
	}
	t.span.Finish()
}

// Context returns the transaction context.
func (t *Transaction) Context() context.Context {
	if t == nil || t.span == nil {
		return context.Background()
	}
	return t.span.Context()
}

// StartSpan starts a child span.
func StartSpan(ctx context.Context, operation, description string) *Span {
	if !enabled {
		return nil
	}

	parentSpan := sentry.SpanFromContext(ctx)
	if parentSpan == nil {
		return nil
	}

	span := spanPool.Get().(*Span)
	span.span = parentSpan.StartChild(operation)
	span.span.Description = description
	return span
}

// StartSpanWithContext starts a child span and returns updated context.
func StartSpanWithContext(ctx context.Context, operation, description string) (context.Context, *Span) {
	span := StartSpan(ctx, operation, description)
	if span == nil {
		return ctx, nil
	}
	return span.span.Context(), span
}

// SetTag sets a tag on the span.
func (s *Span) SetTag(key, value string) {
	if s == nil || s.span == nil {
		return
	}
	s.span.SetTag(key, value)
}

// SetData sets data on the span.
func (s *Span) SetData(key string, value interface{}) {
	if s == nil || s.span == nil {
		return
	}
	s.span.SetData(key, value)
}

// SetStatus sets the span status.
func (s *Span) SetStatus(status sentry.SpanStatus) {
	if s == nil || s.span == nil {
		return
	}
	s.span.Status = status
}

// Finish completes the span and returns it to the pool.
func (s *Span) Finish() {
	if s == nil || s.span == nil {
		return
	}
	s.span.Finish()
	s.span = nil
	spanPool.Put(s)
}

// ShouldSampleHotPath returns true if a hot path operation should be sampled.
// Uses atomic counter for thread-safe sampling.
func ShouldSampleHotPath() bool {
	if !enabled || sampleRate <= 0 {
		return false
	}

	count := atomic.AddUint64(&hotPathCounter, 1)
	// Sample every N frames based on rate (e.g., rate 0.001 = every 1000 frames)
	if sampleRate >= 1.0 {
		return true
	}

	interval := uint64(1.0 / sampleRate)
	return count%interval == 0
}

// MeasureDuration measures the duration of an operation and records it.
func MeasureDuration(start time.Time, operation string) time.Duration {
	duration := time.Since(start)
	if !enabled {
		return duration
	}

	sentry.ConfigureScope(func(scope *sentry.Scope) {
		scope.SetExtra("duration_"+operation, duration.String())
	})

	return duration
}
