package unit

// PayloadLPCM is the payload of a LPCM track.
type PayloadLPCM []byte

func (PayloadLPCM) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadLPCM) IsNil() bool { return p == nil }
