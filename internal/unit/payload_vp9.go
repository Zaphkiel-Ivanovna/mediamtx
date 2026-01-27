package unit

// PayloadVP9 is the payload of a VP9 track.
type PayloadVP9 []byte

func (PayloadVP9) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadVP9) IsNil() bool { return p == nil }
