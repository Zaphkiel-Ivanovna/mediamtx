package unit

// PayloadH265 is the payload of a H265 track.
type PayloadH265 [][]byte

func (PayloadH265) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadH265) IsNil() bool { return p == nil }
