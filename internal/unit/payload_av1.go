package unit

// PayloadAV1 is the payload of an AV1 track.
type PayloadAV1 [][]byte

func (PayloadAV1) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadAV1) IsNil() bool { return p == nil }
