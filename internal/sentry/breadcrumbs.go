package sentry

import (
	"sync"
	"time"

	"github.com/getsentry/sentry-go"
)

// Breadcrumb categories
const (
	BreadcrumbCatConnection = "connection"
	BreadcrumbCatStream     = "stream"
	BreadcrumbCatConfig     = "config"
	BreadcrumbCatAuth       = "auth"
	BreadcrumbCatLog        = "log"
)

// Rate limiting for breadcrumbs to avoid spam
var (
	breadcrumbLock     sync.Mutex
	lastBreadcrumb     = make(map[string]time.Time)
	breadcrumbInterval = 100 * time.Millisecond
)

// AddBreadcrumb adds a breadcrumb with rate limiting.
func AddBreadcrumb(category, message string, level sentry.Level, data map[string]interface{}) {
	if !enabled {
		return
	}

	// Rate limit breadcrumbs by category+message
	key := category + ":" + message
	breadcrumbLock.Lock()
	if last, ok := lastBreadcrumb[key]; ok && time.Since(last) < breadcrumbInterval {
		breadcrumbLock.Unlock()
		return
	}
	lastBreadcrumb[key] = time.Now()
	breadcrumbLock.Unlock()

	sentry.AddBreadcrumb(&sentry.Breadcrumb{
		Category: category,
		Message:  message,
		Level:    level,
		Data:     data,
	})
}

// AddConnectionBreadcrumb adds a connection-related breadcrumb.
func AddConnectionBreadcrumb(message string, data map[string]interface{}) {
	AddBreadcrumb(BreadcrumbCatConnection, message, sentry.LevelInfo, data)
}

// AddStreamBreadcrumb adds a stream-related breadcrumb.
func AddStreamBreadcrumb(message string, data map[string]interface{}) {
	AddBreadcrumb(BreadcrumbCatStream, message, sentry.LevelInfo, data)
}

// AddConfigBreadcrumb adds a configuration-related breadcrumb.
func AddConfigBreadcrumb(message string, data map[string]interface{}) {
	AddBreadcrumb(BreadcrumbCatConfig, message, sentry.LevelInfo, data)
}

// AddAuthBreadcrumb adds an authentication-related breadcrumb.
func AddAuthBreadcrumb(message string, data map[string]interface{}) {
	AddBreadcrumb(BreadcrumbCatAuth, message, sentry.LevelInfo, data)
}

// AddErrorBreadcrumb adds an error-level breadcrumb.
func AddErrorBreadcrumb(category, message string, data map[string]interface{}) {
	AddBreadcrumb(category, message, sentry.LevelError, data)
}

// AddWarningBreadcrumb adds a warning-level breadcrumb.
func AddWarningBreadcrumb(category, message string, data map[string]interface{}) {
	AddBreadcrumb(category, message, sentry.LevelWarning, data)
}

// AddDebugBreadcrumb adds a debug-level breadcrumb.
func AddDebugBreadcrumb(category, message string, data map[string]interface{}) {
	AddBreadcrumb(category, message, sentry.LevelDebug, data)
}

// Connection state breadcrumbs

// BreadcrumbConnectionOpened records a connection opened event.
func BreadcrumbConnectionOpened(protocol, remoteAddr, connectionID string) {
	AddConnectionBreadcrumb("connection opened", map[string]interface{}{
		"protocol":      protocol,
		"remote_addr":   remoteAddr,
		"connection_id": connectionID,
	})
}

// BreadcrumbConnectionClosed records a connection closed event.
func BreadcrumbConnectionClosed(protocol, remoteAddr, connectionID, reason string) {
	AddConnectionBreadcrumb("connection closed", map[string]interface{}{
		"protocol":      protocol,
		"remote_addr":   remoteAddr,
		"connection_id": connectionID,
		"reason":        reason,
	})
}

// Stream state breadcrumbs

// BreadcrumbStreamReady records when a stream becomes ready.
func BreadcrumbStreamReady(path, sourceType string) {
	AddStreamBreadcrumb("stream ready", map[string]interface{}{
		"path":        path,
		"source_type": sourceType,
	})
}

// BreadcrumbStreamClosed records when a stream is closed.
func BreadcrumbStreamClosed(path, reason string) {
	AddStreamBreadcrumb("stream closed", map[string]interface{}{
		"path":   path,
		"reason": reason,
	})
}

// BreadcrumbReaderAdded records when a reader is added.
func BreadcrumbReaderAdded(path, readerType, readerID string) {
	AddStreamBreadcrumb("reader added", map[string]interface{}{
		"path":        path,
		"reader_type": readerType,
		"reader_id":   readerID,
	})
}

// BreadcrumbReaderRemoved records when a reader is removed.
func BreadcrumbReaderRemoved(path, readerType, readerID string) {
	AddStreamBreadcrumb("reader removed", map[string]interface{}{
		"path":        path,
		"reader_type": readerType,
		"reader_id":   readerID,
	})
}

// Config breadcrumbs

// BreadcrumbConfigReloaded records a configuration reload event.
func BreadcrumbConfigReloaded(source string) {
	AddConfigBreadcrumb("configuration reloaded", map[string]interface{}{
		"source": source,
	})
}

// Auth breadcrumbs

// BreadcrumbAuthAttempt records an authentication attempt.
func BreadcrumbAuthAttempt(user, action, protocol string, success bool) {
	level := sentry.LevelInfo
	if !success {
		level = sentry.LevelWarning
	}
	AddBreadcrumb(BreadcrumbCatAuth, "authentication attempt", level, map[string]interface{}{
		"user":     user,
		"action":   action,
		"protocol": protocol,
		"success":  success,
	})
}

// ClearBreadcrumbRateLimit clears the rate limit cache (for testing).
func ClearBreadcrumbRateLimit() {
	breadcrumbLock.Lock()
	lastBreadcrumb = make(map[string]time.Time)
	breadcrumbLock.Unlock()
}
