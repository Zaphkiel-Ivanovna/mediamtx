// Package sentry provides Sentry integration for error tracking and performance monitoring.
package sentry

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/getsentry/sentry-go"
)

var (
	once       sync.Once
	initErr    error
	enabled    bool
	sampleRate float64
)

// Init initializes the Sentry SDK with the provided configuration.
func Init(cfg *Config, version string) error {
	if cfg == nil || !cfg.Enabled || cfg.DSN == "" {
		return nil
	}

	once.Do(func() {
		release := cfg.Release
		if release == "" {
			release = strings.TrimSpace(version)
		}

		opts := sentry.ClientOptions{
			Dsn:              cfg.DSN,
			Environment:      cfg.Environment,
			Release:          release,
			Debug:            cfg.Debug,
			AttachStacktrace: cfg.AttachStacktrace,
			ServerName:       cfg.ServerName,
			SampleRate:       cfg.ErrorSampleRate,
			TracesSampleRate: cfg.TracesSampleRate,
			EnableTracing:    cfg.TracesSampleRate > 0,
		}

		if len(cfg.IgnoreErrors) > 0 {
			opts.BeforeSend = createBeforeSendFilter(cfg.IgnoreErrors)
		}

		initErr = sentry.Init(opts)
		if initErr == nil {
			enabled = true
			sampleRate = cfg.HotPathSampleRate
		}
	})

	return initErr
}

// Enabled returns true if Sentry is initialized and enabled.
func Enabled() bool {
	return enabled
}

// HotPathSampleRate returns the sample rate for hot path operations.
func HotPathSampleRate() float64 {
	return sampleRate
}

// Flush flushes buffered events to Sentry.
func Flush(timeout time.Duration) bool {
	if !enabled {
		return true
	}
	return sentry.Flush(timeout)
}

// Close shuts down the Sentry SDK.
func Close() {
	if !enabled {
		return
	}
	sentry.Flush(2 * time.Second)
}

// CaptureException captures an error and sends it to Sentry.
func CaptureException(err error) *sentry.EventID {
	if !enabled || err == nil {
		return nil
	}
	return sentry.CaptureException(err)
}

// CaptureMessage captures a message and sends it to Sentry.
func CaptureMessage(message string) *sentry.EventID {
	if !enabled {
		return nil
	}
	return sentry.CaptureMessage(message)
}

// WithScope executes a function with a new scope.
func WithScope(f func(scope *sentry.Scope)) {
	if !enabled {
		return
	}
	sentry.WithScope(f)
}

// ConfigureScope configures the current scope.
func ConfigureScope(f func(scope *sentry.Scope)) {
	if !enabled {
		return
	}
	sentry.ConfigureScope(f)
}

// SetTag sets a tag on the current scope.
func SetTag(key, value string) {
	if !enabled {
		return
	}
	sentry.ConfigureScope(func(scope *sentry.Scope) {
		scope.SetTag(key, value)
	})
}

// SetContext sets context data on the current scope.
func SetContext(key string, value sentry.Context) {
	if !enabled {
		return
	}
	sentry.ConfigureScope(func(scope *sentry.Scope) {
		scope.SetContext(key, value)
	})
}

// GetHubFromContext retrieves the hub from context.
func GetHubFromContext(ctx context.Context) *sentry.Hub {
	if !enabled {
		return nil
	}
	return sentry.GetHubFromContext(ctx)
}

// SetHubOnContext attaches a hub to context.
func SetHubOnContext(ctx context.Context, hub *sentry.Hub) context.Context {
	if !enabled || hub == nil {
		return ctx
	}
	return sentry.SetHubOnContext(ctx, hub)
}

// createBeforeSendFilter creates a filter function that ignores events matching patterns.
func createBeforeSendFilter(patterns []string) func(event *sentry.Event, hint *sentry.EventHint) *sentry.Event {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, pattern := range patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sentry: invalid ignore pattern %q: %v\n", pattern, err)
			continue
		}
		compiled = append(compiled, re)
	}

	return func(event *sentry.Event, hint *sentry.EventHint) *sentry.Event {
		if len(compiled) == 0 {
			return event
		}

		message := event.Message
		if message == "" && len(event.Exception) > 0 {
			message = event.Exception[0].Value
		}

		for _, re := range compiled {
			if re.MatchString(message) {
				return nil
			}
		}

		return event
	}
}
