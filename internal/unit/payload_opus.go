package unit

// PayloadOpus is the payload of a Opus track.
type PayloadOpus [][]byte

func (PayloadOpus) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadOpus) IsNil() bool { return p == nil }
