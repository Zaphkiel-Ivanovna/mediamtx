package unit

// PayloadAC3 is the payload of an AC3 track.
type PayloadAC3 [][]byte

func (PayloadAC3) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadAC3) IsNil() bool { return p == nil }
