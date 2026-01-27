package unit

// PayloadMJPEG is the payload of a MJPEG track.
type PayloadMJPEG []byte

func (PayloadMJPEG) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadMJPEG) IsNil() bool { return p == nil }
