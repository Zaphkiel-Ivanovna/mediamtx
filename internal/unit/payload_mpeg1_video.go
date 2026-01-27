package unit

// PayloadMPEG1Video is the payload of a MPEG-1 Video track.
type PayloadMPEG1Video []byte

func (PayloadMPEG1Video) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadMPEG1Video) IsNil() bool { return p == nil }
