package nfqueue

const reinjectSubmitFrameFixedBytes = 41 + 1 + 1 + 4 + reinjectSubmitPMechTailLen

// reinjectEncodedFrameBytes returns the exact encoded byte length of one
// AdjudicatedFrame in encodeSubmitBatch (#20054).
func reinjectEncodedFrameBytes(item AdjudicatedFrame) int {
	dataLen := 0
	if item.Frame.Packet != nil {
		dataLen = len(item.Frame.Packet.Payload())
	}
	return reinjectSubmitFrameFixedBytes + len(item.Origin.Owner) + len(item.Origin.STN) + dataLen
}

// nextReinjectSubmitChunkEnd returns the exclusive end index for the next
// submit chunk starting at start, bounding each chunk by both reinjectMaxFrames
// (64) and the wire message cap reinjectMaxMessage (1 MiB, including the 1-byte
// message type and 2-byte frame count) (#20054).
func nextReinjectSubmitChunkEnd(frames []AdjudicatedFrame, start int) int {
	const maxPayload = reinjectMaxMessage - 1
	used := 2 // uint16 frame count prefix
	end := start
	for end < len(frames) && end-start < reinjectMaxFrames {
		need := reinjectEncodedFrameBytes(frames[end])
		if end > start && used+need > maxPayload {
			break
		}
		used += need
		end++
	}
	return end
}
