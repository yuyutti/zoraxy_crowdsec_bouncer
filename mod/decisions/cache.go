// Package decisions maintains the local CrowdSec decision cache used by the
// stream bouncer.
package decisions

import (
	"container/heap"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/gaissmai/bart"
)

type cachedDecision struct {
	models.Decision
	prefix    netip.Prefix
	expiresAt time.Time
	exactIP   bool
}

// entry is the trie value for one prefix.
type entry struct {
	best *cachedDecision
	// others holds the remaining decisions at the prefix, so the next-best one
	// can be promoted when the winner is removed. It is nil in the common case
	// of a single decision.
	others []*cachedDecision
}

// Cache applies decision stream updates and offers concurrent-safe IP lookups.
// CrowdSec sends deleted decisions as well as new decisions, so the cache can
// retain its last known-good state while a later stream update temporarily
// fails.
type Cache struct {
	// Serialize writers so a replacement can read the previous deadlines and
	// build its index while request readers continue using the current index.
	updates sync.Mutex
	// mu guards decisions and trie. Updates edit the trie in place under the
	// write lock, so lookups block while an update is being applied.
	mu sync.RWMutex
	// decisions maps decision IDs to decisions, so a deleted or replaced ID
	// can be removed from the prefix it was originally indexed under.
	decisions      map[int64]*cachedDecision
	trie           *bart.Table[entry]
	expiry         expiryQueue
	now            func() time.Time
	invalidEntries uint64
}

func NewCache() *Cache {
	return NewCacheWithClock(time.Now)
}

func prefixFromDecision(decision *models.Decision) (netip.Prefix, bool) {
	if decision == nil || decision.Value == nil || decision.Scope == nil {
		return netip.Prefix{}, false
	}
	scope := strings.ToLower(*decision.Scope)
	if scope != "ip" && scope != "range" {
		return netip.Prefix{}, false
	}
	if ip, err := netip.ParseAddr(*decision.Value); err == nil && scope == "ip" {
		// PrefixFrom drops the zone, which would make a zoned decision ban the
		// unzoned address. decisionMatchSpecificity never matched those.
		// Zoned decisions should never appear in practice
		if ip.Zone() != "" {
			return netip.Prefix{}, false
		}
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(*decision.Value)
	if err != nil {
		return netip.Prefix{}, false
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, false
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), true
}

// better reports whether a should win over b at the same prefix: higher
// specificity first, then higher ID.
func better(a, b *cachedDecision) bool {
	if a.exactIP != b.exactIP {
		return a.exactIP
	}
	return a.ID > b.ID
}

// removeAt removes list[i] in place by swapping in the last element. Order is
// not preserved, which is fine because the winner is chosen by scanning. It is
// safe because the trie is only touched under c.mu, so no reader or older
// snapshot shares the slice.
func removeAt(list []*cachedDecision, i int) []*cachedDecision {
	last := len(list) - 1
	list[i] = list[last]
	list[last] = nil // don't retain the decision through the backing array
	if last == 0 {
		return nil
	}
	return list[:last]
}

// removeID removes the decision with the given ID from list, if present.
func removeID(list []*cachedDecision, id int64) []*cachedDecision {
	for i, d := range list {
		if d.ID == id {
			return removeAt(list, i)
		}
	}
	return list
}

// unindex removes the decision from its prefix in the trie.
func (c *Cache) unindex(decision *cachedDecision) {
	c.trie.Modify(decision.prefix, func(old entry, found bool) (entry, bool) {
		if !found {
			return entry{}, true
		}
		if old.best.ID != decision.ID {
			return entry{best: old.best, others: removeID(old.others, decision.ID)}, false
		}
		if len(old.others) == 0 {
			return entry{}, true
		}
		bestIdx := 0
		for i, d := range old.others[1:] {
			if better(d, old.others[bestIdx]) {
				bestIdx = i + 1
			}
		}
		nextBest := old.others[bestIdx]
		return entry{best: nextBest, others: removeAt(old.others, bestIdx)}, false
	})
}

// index adds the decision to its prefix in the trie.
func (c *Cache) index(decision *cachedDecision) {
	c.trie.Modify(decision.prefix, func(old entry, found bool) (entry, bool) {
		if !found {
			return entry{best: decision}, false
		}
		winner, loser := old.best, decision
		if better(decision, old.best) {
			winner, loser = decision, old.best
		}
		return entry{best: winner, others: append(old.others, loser)}, false
	})
}

type UpdateCounts struct {
	AppliedNew     int
	Removed        int
	UnknownDeletes int
}

// Apply updates the cache with one response from /v1/decisions/stream.
func (c *Cache) Apply(update *models.DecisionsStreamResponse) UpdateCounts {
	var counts UpdateCounts
	if update == nil || (len(update.New) == 0 && len(update.Deleted) == 0) {
		return counts
	}

	c.updates.Lock()
	defer c.updates.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()

	var removedDeadlines map[int64]time.Time
	for _, decision := range update.Deleted {
		if decision == nil {
			continue
		}
		if existing, ok := c.decisions[decision.ID]; ok {
			if len(update.New) > 0 {
				if removedDeadlines == nil {
					removedDeadlines = make(map[int64]time.Time)
				}
				removedDeadlines[decision.ID] = existing.expiresAt
			}
			c.remove(existing)
			counts.Removed++
		} else {
			counts.UnknownDeletes++
		}
	}

	now := c.now()
	for _, input := range update.New {
		if input == nil {
			continue
		}
		oldExpiry := removedDeadlines[input.ID]
		if existing, ok := c.decisions[input.ID]; ok {
			oldExpiry = existing.expiresAt
			c.remove(existing)
		}
		if c.add(input, now, oldExpiry) {
			counts.AppliedNew++
		}
	}
	c.expireLocked(now)
	// Repeated stream entries must not accumulate stale expiry events forever.
	if len(c.expiry) > 2*len(c.decisions)+1024 {
		c.rebuildExpiry()
	}
	return counts
}

func (c *Cache) remove(d *cachedDecision) {
	c.unindex(d)
	delete(c.decisions, d.ID)
}

func (c *Cache) add(input *models.Decision, now, oldExpiry time.Time) bool {
	if input.Type == nil || !strings.EqualFold(*input.Type, "ban") {
		return false
	}
	prefix, valid := prefixFromDecision(input)
	if !valid || input.Duration == nil {
		c.invalidEntries++
		return false
	}
	duration, err := time.ParseDuration(*input.Duration)
	if err != nil || duration <= 0 || duration > 10*365*24*time.Hour {
		c.invalidEntries++
		return false
	}
	until := now.Add(duration)
	// CrowdSec reports residual duration. Replays must preserve the earliest
	// local deadline for an ID still held by the cache.
	if !oldExpiry.IsZero() && oldExpiry.Before(until) {
		until = oldExpiry
	}
	if !until.After(now) {
		return false
	}
	d := &cachedDecision{
		Decision: copyDecision(input), prefix: prefix, expiresAt: until,
		exactIP: prefix.IsSingleIP() && strings.EqualFold(*input.Scope, "ip"),
	}
	// Normalize the indexed value without modifying the caller's model.
	if prefix.Addr().Is4() {
		value := prefix.String()
		d.Value = &value
	}
	c.decisions[d.ID] = d
	heap.Push(&c.expiry, expiryEvent{d.ID, until})
	c.index(d)
	return true
}

// GetBan returns the most specific matching IP or CIDR ban decision, if any.
func (c *Cache) GetBan(rawIP string) *models.Decision {
	ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || ip.Zone() != "" {
		return nil
	}
	ip = ip.Unmap()
	c.mu.RLock()
	defer c.mu.RUnlock()
	d := c.findBan(ip)
	if d == nil {
		return nil
	}
	result := copyDecision(&d.Decision)
	return &result
}

func (c *Cache) findBan(ip netip.Addr) *cachedDecision {
	e, ok := c.trie.Lookup(ip)
	if !ok {
		return nil
	}
	now := c.now()
	if e.best.expiresAt.After(now) {
		return e.best
	}
	// Longest prefix lookup stays indexed. Expired winners fall back to other
	// candidates, then a wider matching prefix; never scan the entire cache.
	query := netip.PrefixFrom(ip, ip.BitLen())
	for query.IsValid() {
		prefix, e, ok := c.trie.LookupPrefixLPM(query)
		if !ok {
			return nil
		}
		if e.best.expiresAt.After(now) {
			return e.best
		}
		var best *cachedDecision
		for _, d := range e.others {
			if d.expiresAt.After(now) && (best == nil || better(d, best)) {
				best = d
			}
		}
		if best != nil {
			return best
		}
		if prefix.Bits() == 0 {
			return nil
		}
		query = netip.PrefixFrom(ip, prefix.Bits()-1)
	}
	return nil
}

func NewCacheWithClock(now func() time.Time) *Cache {
	return &Cache{decisions: make(map[int64]*cachedDecision), trie: new(bart.Table[entry]), now: now}
}

type expiryEvent struct {
	id    int64
	until time.Time
}
type expiryQueue []expiryEvent

func (q expiryQueue) Len() int           { return len(q) }
func (q expiryQueue) Less(i, j int) bool { return q[i].until.Before(q[j].until) }
func (q expiryQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *expiryQueue) Push(v any)        { *q = append(*q, v.(expiryEvent)) }
func (q *expiryQueue) Pop() any {
	old := *q
	last := old[len(old)-1]
	*q = old[:len(old)-1]
	return last
}
func (c *Cache) rebuildExpiry() {
	c.expiry = make(expiryQueue, 0, len(c.decisions))
	for id, d := range c.decisions {
		c.expiry = append(c.expiry, expiryEvent{id, d.expiresAt})
	}
	heap.Init(&c.expiry)
}
func (c *Cache) expireLocked(now time.Time) {
	for len(c.expiry) > 0 && !c.expiry[0].until.After(now) {
		e := heap.Pop(&c.expiry).(expiryEvent)
		if d := c.decisions[e.id]; d != nil && d.expiresAt == e.until {
			c.remove(d)
		}
	}
}
func (c *Cache) Expire() {
	c.updates.Lock()
	defer c.updates.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(c.now())
}
func (c *Cache) ActiveCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	count := 0
	now := c.now()
	for _, d := range c.decisions {
		if d.expiresAt.After(now) {
			count++
		}
	}
	return count
}

// Replace is invoked only after a complete snapshot was fetched successfully.
func (c *Cache) Replace(snapshot *models.DecisionsStreamResponse) UpdateCounts {
	var counts UpdateCounts
	if snapshot == nil {
		return counts
	}
	c.updates.Lock()
	defer c.updates.Unlock()

	next := NewCacheWithClock(c.now)
	next.decisions = make(map[int64]*cachedDecision, len(snapshot.New))
	next.expiry = make(expiryQueue, 0, len(snapshot.New))
	now := c.now()
	for _, input := range snapshot.New {
		if input == nil {
			continue
		}
		var oldExpiry time.Time
		if previous := c.decisions[input.ID]; previous != nil {
			oldExpiry = previous.expiresAt
		}
		if existing := next.decisions[input.ID]; existing != nil {
			if until := existing.expiresAt; oldExpiry.IsZero() || until.Before(oldExpiry) {
				oldExpiry = until
			}
			next.remove(existing)
		}
		if next.add(input, now, oldExpiry) {
			counts.AppliedNew++
		}
	}
	for _, deleted := range snapshot.Deleted {
		if deleted != nil && c.decisions[deleted.ID] == nil {
			counts.UnknownDeletes++
		}
	}
	for id := range c.decisions {
		if next.decisions[id] == nil {
			counts.Removed++
		}
	}

	c.mu.Lock()
	c.decisions, c.trie, c.expiry = next.decisions, next.trie, next.expiry
	c.invalidEntries += next.invalidEntries
	c.mu.Unlock()
	return counts
}

func copyDecision(d *models.Decision) models.Decision {
	out := *d
	if d.Simulated != nil {
		v := *d.Simulated
		out.Simulated = &v
	}
	clone := func(p *string) *string {
		if p == nil {
			return nil
		}
		v := *p
		return &v
	}
	out.Scope, out.Value, out.Type = clone(d.Scope), clone(d.Value), clone(d.Type)
	out.Duration, out.Origin, out.Scenario = clone(d.Duration), clone(d.Origin), clone(d.Scenario)
	return out
}

// Ban is an immutable, allocation-free request result; full models are copied
// only by GetBan for callers that need all diagnostic fields.
type Ban struct {
	IP        netip.Addr   `json:"ip"`
	Prefix    netip.Prefix `json:"prefix"`
	ID        int64        `json:"id"`
	Scope     string       `json:"scope"`
	Origin    string       `json:"origin"`
	Scenario  string       `json:"scenario"`
	ExpiresAt time.Time    `json:"expiresAt"`
}

func (c *Cache) LookupBan(raw string) (Ban, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || ip.Zone() != "" {
		return Ban{}, false
	}
	ip = ip.Unmap()
	c.mu.RLock()
	defer c.mu.RUnlock()
	d := c.findBan(ip)
	if d == nil {
		return Ban{IP: ip}, false
	}
	match := Ban{IP: ip, Prefix: d.prefix, ID: d.ID, Origin: "unknown", Scope: *d.Scope, ExpiresAt: d.expiresAt.UTC()}
	if d.Origin != nil {
		match.Origin = *d.Origin
	}
	if d.Scenario != nil {
		match.Scenario = *d.Scenario
	}
	return match, true
}

func (c *Cache) InvalidCount() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.invalidEntries
}
