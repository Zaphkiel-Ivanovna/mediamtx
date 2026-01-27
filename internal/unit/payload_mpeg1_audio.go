package unit

// PayloadMPEG1Audio is the payload of a MPEG-1 Audio track.
type PayloadMPEG1Audio [][]byte

func (PayloadMPEG1Audio) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadMPEG1Audio) IsNil() bool { return p == nil }
