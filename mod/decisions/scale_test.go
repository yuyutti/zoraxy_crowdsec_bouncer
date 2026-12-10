package decisions

import (
	"fmt"
	"testing"

	"github.com/crowdsecurity/crowdsec/pkg/models"
)

// BenchmarkDecisionScale can also be copied unchanged to the baseline checkout.
func BenchmarkDecisionScale(b *testing.B) {
	for _, size := range []int{600_000, 1_000_000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			update := &models.DecisionsStreamResponse{New: make([]*models.Decision, 0, size)}
			for i := range size - 2 {
				update.New = append(update.New, decision(int64(i+1), "ip", fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255), "ban"))
			}
			update.New = append(update.New, decision(int64(size-1), "ip", "2001:db8::1", "ban"), decision(int64(size), "range", "192.0.2.0/24", "ban"))
			b.Run("Build", func(b *testing.B) {
				for b.Loop() {
					NewCache().Replace(update)
				}
			})
			cache := NewCache()
			cache.Replace(update)
			for _, lookup := range []struct {
				name, ip string
				hit      bool
			}{
				{"IPv4", "10.0.0.1", true}, {"IPv6", "2001:db8::1", true},
				{"CIDR", "192.0.2.123", true}, {"Miss", "198.51.100.1", false},
			} {
				b.Run(lookup.name, func(b *testing.B) {
					for b.Loop() {
						if _, found := cache.LookupBan(lookup.ip); found != lookup.hit {
							b.Fatal("unexpected BAN match")
						}
					}
				})
			}
			batch := &models.DecisionsStreamResponse{Deleted: update.New[:1000]}
			b.Run("Delete1000", func(b *testing.B) {
				for b.Loop() {
					b.StopTimer()
					cache.Apply(&models.DecisionsStreamResponse{New: batch.Deleted})
					b.StartTimer()
					cache.Apply(batch)
				}
			})
		})
	}
}
