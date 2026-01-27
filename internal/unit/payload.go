package unit

// Payload is a codec-dependent payload.
type Payload interface {
	isPayload()
	// IsNil reports whether the payload is nil.
	// This avoids using reflect.ValueOf() in the hot path.
	IsNil() bool
}
