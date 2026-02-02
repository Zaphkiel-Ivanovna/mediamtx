package sentry

// Config holds Sentry configuration options.
type Config struct {
	// Enable Sentry error monitoring and performance tracking.
	Enabled bool

	// Sentry DSN (Data Source Name) from project settings.
	DSN string

	// Environment name (e.g., "production", "staging").
	Environment string

	// Release version. Defaults to MediaMTX version if empty.
	Release string

	// Sample rate for transactions (0.0 to 1.0).
	TracesSampleRate float64

	// Sample rate for error events (0.0 to 1.0).
	ErrorSampleRate float64

	// Sample rate for hot path operations (frame processing).
	// Keep very low to avoid performance impact.
	HotPathSampleRate float64

	// Enable Sentry SDK debug mode.
	Debug bool

	// Attach stack traces to all events.
	AttachStacktrace bool

	// Server name to identify this instance.
	ServerName string

	// Error message patterns to ignore (regex).
	IgnoreErrors []string
}
