package httpp

import (
	"net/http"
	"runtime"

	sentrypkg "github.com/bluenviron/mediamtx/internal/sentry"
)

// exit when there's a panic inside the HTTP handler.
// https://github.com/golang/go/issues/16542
type handlerExitOnPanic struct {
	h http.Handler
}

func (h *handlerExitOnPanic) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		err := recover()
		if err != nil {
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)

			// Capture in Sentry before exit
			sentrypkg.CaptureAndExit(err, buf[:n])
		}
	}()
	h.h.ServeHTTP(w, r)
}
