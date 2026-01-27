package unit

// PayloadKLV is the payload of a KLV track.
type PayloadKLV []byte

func (PayloadKLV) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadKLV) IsNil() bool { return p == nil }
