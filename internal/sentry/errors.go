package sentry

import (
	"github.com/getsentry/sentry-go"
)

// ErrorCategory represents a classification of errors.
type ErrorCategory string

const (
	// CategoryAuth represents authentication/authorization errors.
	CategoryAuth ErrorCategory = "auth"
	// CategoryProtocol represents protocol-level errors.
	CategoryProtocol ErrorCategory = "protocol"
	// CategoryStream represents stream processing errors.
	CategoryStream ErrorCategory = "stream"
	// CategoryConfig represents configuration errors.
	CategoryConfig ErrorCategory = "config"
	// CategoryInternal represents internal server errors.
	CategoryInternal ErrorCategory = "internal"
	// CategoryNetwork represents network-related errors.
	CategoryNetwork ErrorCategory = "network"
)

// CaptureError captures an error with category and additional context.
func CaptureError(err error, category ErrorCategory, extra map[string]interface{}) *sentry.EventID {
	if !enabled || err == nil {
		return nil
	}

	var eventID *sentry.EventID
	sentry.WithScope(func(scope *sentry.Scope) {
		scope.SetTag("error.category", string(category))

		if extra != nil {
			for k, v := range extra {
				scope.SetExtra(k, v)
			}
		}

		eventID = sentry.CaptureException(err)
	})

	return eventID
}

// CaptureAuthError captures an authentication-related error.
func CaptureAuthError(err error, user, action, protocol string) *sentry.EventID {
	return CaptureError(err, CategoryAuth, map[string]interface{}{
		"user":     user,
		"action":   action,
		"protocol": protocol,
	})
}

// CaptureProtocolError captures a protocol-level error.
func CaptureProtocolError(err error, protocol, connectionID string) *sentry.EventID {
	return CaptureError(err, CategoryProtocol, map[string]interface{}{
		"protocol":      protocol,
		"connection_id": connectionID,
	})
}

// CaptureStreamError captures a stream processing error.
func CaptureStreamError(err error, path, codec string) *sentry.EventID {
	return CaptureError(err, CategoryStream, map[string]interface{}{
		"path":  path,
		"codec": codec,
	})
}

// CaptureConfigError captures a configuration error.
func CaptureConfigError(err error, field string) *sentry.EventID {
	return CaptureError(err, CategoryConfig, map[string]interface{}{
		"field": field,
	})
}

// SetFingerprint sets a custom fingerprint for error grouping.
func SetFingerprint(fingerprint []string) {
	if !enabled {
		return
	}
	sentry.ConfigureScope(func(scope *sentry.Scope) {
		scope.SetFingerprint(fingerprint)
	})
}

// SetConnectionContext sets connection-related context.
func SetConnectionContext(connectionID, protocol, remoteAddr string) {
	if !enabled {
		return
	}
	sentry.ConfigureScope(func(scope *sentry.Scope) {
		scope.SetContext("connection", sentry.Context{
			"id":          connectionID,
			"protocol":    protocol,
			"remote_addr": remoteAddr,
		})
	})
}

// SetStreamContext sets stream-related context.
func SetStreamContext(path, sourceType string, readerCount int) {
	if !enabled {
		return
	}
	sentry.ConfigureScope(func(scope *sentry.Scope) {
		scope.SetContext("stream", sentry.Context{
			"path":         path,
			"source_type":  sourceType,
			"reader_count": readerCount,
		})
	})
}
