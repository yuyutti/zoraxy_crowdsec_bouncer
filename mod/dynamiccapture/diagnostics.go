package dynamiccapture

import (
	"sync"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/decisions"
)

const recentDenialLimit = 64

type Denial struct {
	At  time.Time
	Ban decisions.Ban // An invalid IP means the resolver could not identify the client.
}

// Denials holds a fixed number of recent request results in process memory.
type Denials struct {
	mu      sync.Mutex
	entries [recentDenialLimit]Denial
	next    int
	count   int
}

func (d *Denials) record(ban decisions.Ban) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.entries[d.next] = Denial{At: time.Now().UTC(), Ban: ban}
	d.next = (d.next + 1) % len(d.entries)
	d.count = min(d.count+1, len(d.entries))
}

func (d *Denials) Recent() []Denial {
	d.mu.Lock()
	defer d.mu.Unlock()
	recent := make([]Denial, 0, d.count)
	for i := 0; i < d.count; i++ {
		recent = append(recent, d.entries[(d.next+len(d.entries)-1-i)%len(d.entries)])
	}
	return recent
}
