package filter

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// tickingClock returns a later time on every call, so timestamps record the
// order in which they were taken.
type tickingClock struct{ n atomic.Int64 }

func (c *tickingClock) now() time.Time {
	return time.Unix(0, c.n.Add(1))
}

func (c *tickingClock) last() time.Time {
	return time.Unix(0, c.n.Load())
}

// Concurrent updates of one history record must leave it with the latest
// timestamp taken, and never with LastSeen before FirstSeen.
func TestHistoryTimestampsFollowCommitOrder(t *testing.T) {
	t.Run("connections", func(t *testing.T) {
		obs := NewFilterObserver(100)
		clock := &tickingClock{}
		obs.now = clock.now
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 500; i++ {
					obs.RecordConnection("tcp", "10.0.0.1", 443, "", true)
				}
			}()
		}
		wg.Wait()
		conns := obs.GetConnections("")
		require.Len(t, conns, 1)
		require.False(t, conns[0].LastSeen.Before(conns[0].FirstSeen))
		require.Equal(t, clock.last(), conns[0].LastSeen)
	})

	t.Run("dns queries", func(t *testing.T) {
		obs := NewFilterObserver(100)
		clock := &tickingClock{}
		obs.now = clock.now
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 500; i++ {
					obs.RecordDNS("example.com", true)
				}
			}()
		}
		wg.Wait()
		queries := obs.GetDNSQueries("")
		require.Len(t, queries, 1)
		require.False(t, queries[0].LastSeen.Before(queries[0].FirstSeen))
		require.Equal(t, clock.last(), queries[0].LastSeen)
	})
}

// When history is full, the record seen longest ago is evicted; updating a
// record makes it recent again.
func TestHistoryEvictsLeastRecentlySeen(t *testing.T) {
	obs, clock := newObserverWithClock(3)
	for _, ip := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		obs.RecordConnection("tcp", ip, 443, "", true)
		obs.RecordDNS(ip+".example", true)
		clock.advance(time.Second)
	}
	obs.RecordConnection("tcp", "10.0.0.1", 443, "", true)
	obs.RecordDNS("10.0.0.1.example", true)
	clock.advance(time.Second)
	obs.RecordConnection("tcp", "10.0.0.4", 443, "", true)
	obs.RecordDNS("10.0.0.4.example", true)

	var ips []string
	for _, c := range obs.GetConnections("") {
		ips = append(ips, c.Key.IP)
	}
	require.ElementsMatch(t, []string{"10.0.0.1", "10.0.0.3", "10.0.0.4"}, ips)
	var names []string
	for _, q := range obs.GetDNSQueries("") {
		names = append(names, q.Domain)
	}
	require.ElementsMatch(t, []string{"10.0.0.1.example", "10.0.0.3.example", "10.0.0.4.example"}, names)

	// Clearing history also clears the eviction order.
	obs.ClearHistory()
	for i := 0; i < 5; i++ {
		obs.RecordConnection("tcp", fmt.Sprintf("10.1.0.%d", i), 443, "", true)
	}
	require.Len(t, obs.GetConnections(""), 3)
}

func BenchmarkRecordConnectionAtCapacity(b *testing.B) {
	obs := NewFilterObserver(defaultMaxFilterHistory)
	for i := 0; i < defaultMaxFilterHistory; i++ {
		obs.RecordConnection("tcp", fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), 443, "", true)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		obs.RecordConnection("tcp", fmt.Sprintf("11.%d.%d.%d", i>>16&255, i>>8&255, i&255), 443, "", true)
	}
}

// The policy getters return copies: changing a returned entry must not
// change what the observer stores.
func TestPolicyGettersReturnCopies(t *testing.T) {
	obs := NewFilterObserver(0)
	obs.AddAllowlistDomain("allowed.example")
	obs.AddDomainBlocklistEntry("blocked.example", "test")
	obs.AddBlocklistEntry("tcp", "10.0.0.1", 443, "test")

	obs.GetAllowlistDomains()[0].Domain = "changed.example"
	obs.GetDomainBlocklistEntries()[0].Domain = "changed.example"
	obs.GetBlocklistEntries()[0].IP = "10.9.9.9"

	require.Equal(t, "allowed.example", obs.GetAllowlistDomains()[0].Domain)
	require.Equal(t, "blocked.example", obs.GetDomainBlocklistEntries()[0].Domain)
	require.Equal(t, "10.0.0.1", obs.GetBlocklistEntries()[0].IP)
}

// A snapshot never shows dynamic entries with enforcement off: entries turn
// enforcement on, and it can only be turned off once they are gone.
func TestAllowlistSnapshotIsConsistent(t *testing.T) {
	obs := NewFilterObserver(0)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			obs.AddAllowlistDomain("example.com")
			obs.RemoveAllowlistDomain("example.com")
			_ = obs.DisableDynamicAllowlistEnforcement()
		}
	}()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		domains, _, enforced := obs.AllowlistSnapshot()
		if len(domains) > 0 && !enforced {
			close(stop)
			wg.Wait()
			t.Fatalf("snapshot shows %d entries with enforcement off", len(domains))
		}
	}
	close(stop)
	wg.Wait()
}

// Events for one rule arrive in the order the rule changed: every
// subscriber's last event matches the final state. With many subscribers,
// two concurrent publishers visit them in different orders, so events
// published after the lock is released reach some subscribers swapped.
func TestPolicyEventsFollowMutationOrder(t *testing.T) {
	obs := NewFilterObserver(0)
	for round := 0; round < 200; round++ {
		subs := make([]chan Event, 200)
		for i := range subs {
			subs[i] = obs.Subscribe()
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); obs.AddDomainBlocklistEntry("example.com", "test") }()
		go func() { defer wg.Done(); obs.RemoveDomainBlocklistEntry("example.com") }()
		wg.Wait()

		present := len(obs.GetDomainBlocklistEntries()) > 0
		for i, ch := range subs {
			obs.Unsubscribe(ch)
			last := ""
			for ev := range ch {
				if data, ok := ev.Data.(map[string]interface{}); ok {
					last, _ = data["action"].(string)
				}
			}
			if present {
				require.Equal(t, "added", last, "round %d, subscriber %d: rule present", round, i)
			} else if last != "" {
				require.Equal(t, "removed", last, "round %d, subscriber %d: rule absent", round, i)
			}
		}
		obs.RemoveDomainBlocklistEntry("example.com")
	}
}

// A domain block keeps applying to addresses the guest resolved before it
// was added, even after the DNS cache evicts them.
func TestDomainBlockSurvivesDNSCacheEviction(t *testing.T) {
	t.Run("address evicted", func(t *testing.T) {
		obs := NewFilterObserver(2)
		obs.RecordDNSResolution("blocked.example", []string{"1.1.1.1"})
		obs.AddDomainBlocklistEntry("blocked.example", "test")
		obs.RecordDNSResolution("a.example", []string{"2.2.2.2"})
		obs.RecordDNSResolution("b.example", []string{"3.3.3.3"})
		require.Empty(t, obs.domainsForIP("1.1.1.1"), "test setup: the address must be evicted")
		require.True(t, obs.IsBlocked("tcp", "1.1.1.1", 443))
	})

	t.Run("name evicted from a kept address", func(t *testing.T) {
		obs := NewFilterObserver(0)
		obs.RecordDNSResolution("blocked.example", []string{"1.1.1.1"})
		obs.AddDomainBlocklistEntry("blocked.example", "test")
		for i := 0; i < maxNamesPerIP; i++ {
			obs.RecordDNSResolution(fmt.Sprintf("alias%d.example", i), []string{"1.1.1.1"})
		}
		require.NotContains(t, obs.domainsForIP("1.1.1.1"), "blocked.example", "test setup: the name must be evicted")
		require.True(t, obs.IsBlocked("tcp", "1.1.1.1", 443))
	})

	t.Run("answer recorded after the block", func(t *testing.T) {
		obs := NewFilterObserver(2)
		obs.AddDomainBlocklistEntry("blocked.example", "test")
		obs.RecordDNSResolution("www.blocked.example", []string{"1.1.1.1"})
		obs.RecordDNSResolution("a.example", []string{"2.2.2.2"})
		obs.RecordDNSResolution("b.example", []string{"3.3.3.3"})
		require.True(t, obs.IsBlocked("tcp", "1.1.1.1", 443))
	})

	t.Run("removing the block lifts it", func(t *testing.T) {
		obs := NewFilterObserver(2)
		obs.RecordDNSResolution("blocked.example", []string{"1.1.1.1"})
		obs.AddDomainBlocklistEntry("blocked.example", "test")
		obs.RecordDNSResolution("a.example", []string{"2.2.2.2"})
		obs.RecordDNSResolution("b.example", []string{"3.3.3.3"})
		require.True(t, obs.RemoveDomainBlocklistEntry("blocked.example"))
		require.False(t, obs.IsBlocked("tcp", "1.1.1.1", 443))
	})
}

func TestIsDomainBlocked(t *testing.T) {
	obs := NewFilterObserver(0)
	require.False(t, obs.IsDomainBlocked("example.com"))
	obs.AddDomainBlocklistEntry("example.com", "test")
	require.True(t, obs.IsDomainBlocked("example.com"))
	require.True(t, obs.IsDomainBlocked("www.example.com"))
	require.True(t, obs.IsDomainBlocked("WWW.Example.COM."))
	require.False(t, obs.IsDomainBlocked("notexample.com"))
}
