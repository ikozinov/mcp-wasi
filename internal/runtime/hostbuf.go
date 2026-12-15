package runtime

import (
	"math"
	"sync"
)

const maxHostBuffers = 128

// hostBufStore holds temporary byte buffers returned by host functions until
// the guest pulls them via mcpwasi.read_host_buf.
type hostBufStore struct {
	mu     sync.Mutex
	nextID uint32
	bufs   map[uint32][]byte
}

func newHostBufStore() *hostBufStore {
	return &hostBufStore{
		nextID: 1,
		bufs:   make(map[uint32][]byte),
	}
}

func (s *hostBufStore) Put(data []byte) (uint32, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.bufs) >= maxHostBuffers {
		return 0, false
	}
	id := s.nextID
	s.nextID++
	if s.nextID == 0 {
		s.nextID = 1
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	s.bufs[id] = cp
	return id, true
}

func (s *hostBufStore) Take(handle uint32) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, ok := s.bufs[handle]
	if !ok {
		return nil, false
	}
	delete(s.bufs, handle)
	return data, true
}

func (s *hostBufStore) Clear() {
	s.mu.Lock()
	clear(s.bufs)
	s.mu.Unlock()
}

func lenUint32(b []byte) uint32 {
	n := len(b)
	if n <= 0 {
		return 0
	}
	if n > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}
