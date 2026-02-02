package logger

import (
	"bytes"
	"fmt"
	"time"

	"github.com/getsentry/sentry-go"
)

type destinationSentry struct {
	buf bytes.Buffer
}

func newDestinationSentry() destination {
	return &destinationSentry{}
}

func (d *destinationSentry) log(_ time.Time, level Level, format string, args ...any) {
	d.buf.Reset()
	fmt.Fprintf(&d.buf, format, args...)
	message := d.buf.String()

	switch level {
	case Error:
		sentry.CaptureMessage(message)

	case Warn:
		sentry.AddBreadcrumb(&sentry.Breadcrumb{
			Category: "log",
			Message:  message,
			Level:    sentry.LevelWarning,
		})

	case Info:
		sentry.AddBreadcrumb(&sentry.Breadcrumb{
			Category: "log",
			Message:  message,
			Level:    sentry.LevelInfo,
		})

	case Debug:
		sentry.AddBreadcrumb(&sentry.Breadcrumb{
			Category: "log",
			Message:  message,
			Level:    sentry.LevelDebug,
		})
	}
}

func (d *destinationSentry) close() {
	// Sentry flush is handled by core shutdown
}
