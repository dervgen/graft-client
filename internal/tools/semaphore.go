package tools

import (
	"context"
	"sync"
)

// ResizableSemaphore is a concurrency semaphore whose slot limit can be updated
// at runtime via SetLimit without interrupting in-flight holders. Raising the
// limit wakes waiting acquirers immediately; lowering the limit lets in-flight
// holders drain naturally before admitting new acquisitions.
type ResizableSemaphore struct {
	notify chan struct{}
	mu     sync.Mutex
	inUse  int
	limit  int
}

// NewResizableSemaphore creates a ResizableSemaphore with the given positive limit.
func NewResizableSemaphore(limit int) *ResizableSemaphore {
	if limit < 1 {
		limit = 1
	}
	return &ResizableSemaphore{
		notify: make(chan struct{}),
		limit:  limit,
	}
}

// TryAcquire acquires a single slot without blocking and reports whether it succeeded.
func (s *ResizableSemaphore) TryAcquire() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inUse < s.limit {
		s.inUse++
		return true
	}
	return false
}

// Acquire blocks until a slot is acquired or ctx is canceled.
func (s *ResizableSemaphore) Acquire(ctx context.Context) error {
	if s == nil {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.mu.Lock()
		if s.inUse < s.limit {
			s.inUse++
			s.mu.Unlock()
			return nil
		}
		if s.notify == nil {
			s.notify = make(chan struct{})
		}
		ch := s.notify
		s.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Release returns a previously acquired slot and wakes waiting acquirers when
// available capacity exists under the current limit.
func (s *ResizableSemaphore) Release() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.inUse > 0 {
		s.inUse--
		if s.inUse < s.limit && s.notify != nil {
			close(s.notify)
			s.notify = make(chan struct{})
		}
	}
	s.mu.Unlock()
}

// SetLimit dynamically updates the semaphore slot limit without disrupting
// in-flight holders. Values < 1 are clamped to 1.
func (s *ResizableSemaphore) SetLimit(limit int) {
	if s == nil {
		return
	}
	if limit < 1 {
		limit = 1
	}
	s.mu.Lock()
	prev := s.limit
	s.limit = limit
	if limit > prev && s.inUse < s.limit && s.notify != nil {
		close(s.notify)
		s.notify = make(chan struct{})
	}
	s.mu.Unlock()
}

// Usage returns the current in-use count and configured slot limit.
func (s *ResizableSemaphore) Usage() (inUse, limit int) {
	if s == nil {
		return 0, 0
	}
	s.mu.Lock()
	inUse, limit = s.inUse, s.limit
	s.mu.Unlock()
	return inUse, limit
}
