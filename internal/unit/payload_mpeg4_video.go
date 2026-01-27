package unit

// PayloadMPEG4Video is the payload of a MPEG-4 Video track.
type PayloadMPEG4Video []byte

func (PayloadMPEG4Video) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadMPEG4Video) IsNil() bool { return p == nil }
