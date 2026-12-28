package runtime

import (
	"sync"
	"unicode/utf8"

	"github.com/ikozinov/mcp-wasi/internal/httpbridge"
)

const (
	maxOpenHTTPStreams      = 8
	maxHTTPReadScratchBytes = 64 * 1024
)

// httpStreamStore tracks open streaming HTTP responses scoped to a single guest call.
type httpStreamStore struct {
	mu      sync.Mutex
	nextID  uint32
	streams map[uint32]*httpbridge.Stream
}

func newHTTPStreamStore() *httpStreamStore {
	return &httpStreamStore{
		nextID:  1,
		streams: make(map[uint32]*httpbridge.Stream),
	}
}

func (s *httpStreamStore) HasCapacity() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams) < maxOpenHTTPStreams
}

func (s *httpStreamStore) Put(st *httpbridge.Stream) (uint32, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.streams) >= maxOpenHTTPStreams {
		return 0, false
	}
	id := s.nextID
	s.nextID++
	if s.nextID == 0 {
		s.nextID = 1
	}
	s.streams[id] = st
	return id, true
}

func (s *httpStreamStore) Get(id uint32) (*httpbridge.Stream, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.streams[id]
	return st, ok
}

func (s *httpStreamStore) Close(id uint32) {
	s.mu.Lock()
	st, ok := s.streams[id]
	if ok {
		delete(s.streams, id)
	}
	s.mu.Unlock()

	if ok && st != nil {
		st.Close()
	}
}

func (s *httpStreamStore) CloseAll() {
	s.mu.Lock()
	if len(s.streams) == 0 {
		s.mu.Unlock()
		return
	}
	toClose := make([]*httpbridge.Stream, 0, len(s.streams))
	for _, st := range s.streams {
		toClose = append(toClose, st)
	}
	clear(s.streams)
	s.mu.Unlock()

	for _, st := range toClose {
		if st != nil {
			st.Close()
		}
	}
}

func (s *httpStreamStore) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

// truncateUTF8 trims s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func truncateUTF8(s string, maxBytes int) []byte {
	if maxBytes <= 0 || s == "" {
		return nil
	}
	if len(s) <= maxBytes {
		return []byte(s)
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	if end == 0 {
		return nil
	}
	return []byte(s[:end])
}
