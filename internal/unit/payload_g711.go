package unit

// PayloadG711 is the payload of a G711 track.
type PayloadG711 []byte

func (PayloadG711) isPayload() {}

// IsNil reports whether the payload is nil.
func (p PayloadG711) IsNil() bool { return p == nil }
