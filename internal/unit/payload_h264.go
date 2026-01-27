package unit

// PayloadH264 is the payload of a H264 track.
type PayloadH264 [][]byte

func (PayloadH264) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadH264) IsNil() bool { return p == nil }
