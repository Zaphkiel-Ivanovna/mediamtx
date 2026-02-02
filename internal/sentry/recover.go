package sentry

import (
	"context"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"github.com/getsentry/sentry-go"
)

// RecoverWithSentry recovers from panics and reports to Sentry.
// After capture, it re-panics to maintain the original behavior.
// Usage: defer sentry.RecoverWithSentry(ctx)
func RecoverWithSentry(ctx context.Context) {
	if err := recover(); err != nil {
		if enabled {
			hub := sentry.GetHubFromContext(ctx)
			if hub == nil {
				hub = sentry.CurrentHub().Clone()
			}

			hub.RecoverWithContext(ctx, err)
			sentry.Flush(2 * time.Second)
		}

		// Re-panic to maintain original behavior
		panic(err)
	}
}

// RecoverAndLog recovers from panics, reports to Sentry, logs, and exits.
// Use this for critical goroutines where you want controlled shutdown.
func RecoverAndLog(ctx context.Context) {
	if err := recover(); err != nil {
		stack := debug.Stack()

		if enabled {
			hub := sentry.GetHubFromContext(ctx)
			if hub == nil {
				hub = sentry.CurrentHub().Clone()
			}

			hub.WithScope(func(scope *sentry.Scope) {
				scope.SetLevel(sentry.LevelFatal)
				scope.SetExtra("stack_trace", string(stack))
			})

			hub.RecoverWithContext(ctx, err)
			sentry.Flush(2 * time.Second)
		}

		fmt.Fprintf(os.Stderr, "panic: %v\n\n%s", err, stack)
		os.Exit(1)
	}
}

// RecoverSilent recovers from panics and reports to Sentry without re-panicking.
// Use this for non-critical goroutines where you want graceful recovery.
func RecoverSilent(ctx context.Context, onRecover func(err interface{})) {
	if err := recover(); err != nil {
		if enabled {
			hub := sentry.GetHubFromContext(ctx)
			if hub == nil {
				hub = sentry.CurrentHub().Clone()
			}

			hub.RecoverWithContext(ctx, err)
			sentry.Flush(2 * time.Second)
		}

		if onRecover != nil {
			onRecover(err)
		}
	}
}

// WrapPanicHandler wraps a function with panic recovery and Sentry reporting.
func WrapPanicHandler(ctx context.Context, fn func()) func() {
	return func() {
		defer RecoverWithSentry(ctx)
		fn()
	}
}

// SafeGo starts a goroutine with panic recovery.
func SafeGo(ctx context.Context, fn func()) {
	go func() {
		defer RecoverSilent(ctx, nil)
		fn()
	}()
}

// SafeGoWithRecover starts a goroutine with panic recovery and a custom handler.
func SafeGoWithRecover(ctx context.Context, fn func(), onRecover func(err interface{})) {
	go func() {
		defer RecoverSilent(ctx, onRecover)
		fn()
	}()
}

// CaptureAndExit captures a panic to Sentry, logs it, and exits.
// This is for use in the main panic handler.
func CaptureAndExit(err interface{}, stack []byte) {
	if enabled {
		hub := sentry.CurrentHub().Clone()

		hub.WithScope(func(scope *sentry.Scope) {
			scope.SetLevel(sentry.LevelFatal)
			scope.SetExtra("stack_trace", string(stack))
		})

		eventID := hub.Recover(err)
		if eventID != nil {
			sentry.Flush(2 * time.Second)
		}
	}

	fmt.Fprintf(os.Stderr, "panic: %v\n\n%s", err, stack)
	os.Exit(1)
}
