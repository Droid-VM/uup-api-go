package uup

import (
	"container/list"
	"context"
	"errors"
	"log"
	"sync"
	"time"
)

// One byte-budgeted LRU for encoded responses, decoded metadata and FE3 links.
// Values are immutable after publication. Only successful loads enter the LRU.
type value struct {
	data  any
	size  int64
	until time.Time
}
type entry struct {
	key string
	v   value
}
type flight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	keep    bool // finish and cache the load even after every waiter has left
	v       value
	err     error
}
type memo struct {
	mu           sync.Mutex
	lru          list.List
	entries      map[string]*list.Element
	pending      map[string]*flight
	used, budget int64
	timeout      time.Duration
}

func newMemo(budget int64, timeout time.Duration) *memo {
	return &memo{entries: map[string]*list.Element{}, pending: map[string]*flight{}, budget: budget, timeout: timeout}
}
func (m *memo) remove(e *list.Element) {
	x := e.Value.(entry)
	delete(m.entries, x.key)
	m.used -= x.v.size
	m.lru.Remove(e)
}

// sweep drops expired entries, so that reloading them does not push out live
// ones: a file list expires while the links of a large revision are fetched.
func (m *memo) sweep() {
	now := time.Now()
	for e := m.lru.Front(); e != nil; {
		next := e.Next()
		if !now.Before(e.Value.(entry).v.until) {
			m.remove(e)
		}
		e = next
	}
}

// Cache fills run outside net/http's handler goroutine. Keep the same panic
// isolation without printing upstream data, and release all waiters on error.
func fill(ctx context.Context, load func(context.Context) (value, error)) (v value, err error) {
	defer func() {
		if recover() != nil {
			log.Print("uup: cache fill panicked")
			v = value{}
			err = errors.New("cache fill failed")
		}
	}()
	return load(ctx)
}
func (m *memo) get(ctx context.Context, key string, slots chan struct{}, load func(context.Context) (value, error)) (any, error) {
	return m.load(ctx, key, slots, false, load)
}

// getKeep is get for loads that are slow and expensive upstream. A caller that
// gives up does not cancel the load, so its retry joins it or finds the result
// instead of starting over. The memo timeout and slots still bound the work.
func (m *memo) getKeep(ctx context.Context, key string, slots chan struct{}, load func(context.Context) (value, error)) (any, error) {
	return m.load(ctx, key, slots, true, load)
}
func (m *memo) load(ctx context.Context, key string, slots chan struct{}, keep bool, load func(context.Context) (value, error)) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if e := m.entries[key]; e != nil {
		x := e.Value.(entry)
		if time.Now().Before(x.v.until) {
			m.lru.MoveToFront(e)
			m.mu.Unlock()
			return x.v.data, nil
		}
		m.remove(e)
	}
	f := m.pending[key]
	leader := f == nil
	if leader {
		if slots != nil {
			select {
			case slots <- struct{}{}:
			default:
				m.mu.Unlock()
				return nil, busy()
			}
		}
		work, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.timeout)
		f = &flight{done: make(chan struct{}), cancel: cancel, keep: keep}
		m.pending[key] = f
		go func() {
			defer cancel()
			v, err := fill(work, load)
			m.mu.Lock()
			if slots != nil {
				<-slots
			}
			if m.pending[key] == f {
				delete(m.pending, key)
				if err == nil && work.Err() == nil && time.Now().Before(v.until) {
					x := v
					x.size += int64(len(key)) + 256
					if x.size <= m.budget {
						if m.used+x.size > m.budget {
							m.sweep()
						}
						for m.used+x.size > m.budget || m.lru.Len() >= 4096 {
							m.remove(m.lru.Back())
						}
						m.entries[key] = m.lru.PushFront(entry{key, x})
						m.used += x.size
					}
				}
			}
			f.v, f.err = v, err
			close(f.done)
			m.mu.Unlock()
		}()
	}
	f.waiters++
	m.mu.Unlock()
	select {
	case <-f.done:
		return f.v.data, f.err
	case <-ctx.Done():
		m.mu.Lock()
		f.waiters--
		if f.waiters == 0 && !f.keep && m.pending[key] == f {
			delete(m.pending, key)
			f.cancel()
		}
		m.mu.Unlock()
		return nil, ctx.Err()
	}
}
