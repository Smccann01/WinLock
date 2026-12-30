package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"time"

	"winlock/internal/telemetry"
)

type liveMatch struct {
	ID                     string
	Device, Label, EventID string
	Observed, Received     time.Time
	Peer                   telemetry.Peer
	Event                  honeyEvent
	Partial, Truncated     bool
}

// Match on observation time, including delayed uploads. Never join using an
// imported hostname or the time the receiver happened to drain the queue.
func liveMatches(ctx context.Context, db *sql.DB, events []honeyEvent, now time.Time) ([]liveMatch, bool, error) {
	if len(events) == 0 {
		return nil, false, nil
	}
	index := map[string][]honeyEvent{}
	for _, e := range events {
		if !e.Timestamp.After(now.Add(5 * time.Minute)) {
			index[e.Attacker] = append(index[e.Attacker], e)
		}
	}
	rows, err := db.QueryContext(ctx, `SELECT d.id,d.label,r.received,r.payload FROM records r JOIN devices d ON r.device=d.id
 WHERE d.revoked=0 AND d.fixture=0 AND d.peers=1 AND d.serial IS NOT NULL AND r.received>=?
 ORDER BY r.received DESC,r.seq DESC,d.id LIMIT 501`, now.Add(-30*time.Minute).Unix())
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var result []liveMatch
	type pair struct {
		device, ip, started string
		pid                 uint32
		event               honeyEvent
	}
	seen := map[pair]bool{}
	count := 0
	for rows.Next() {
		if count == 500 {
			return result, true, nil
		}
		count++
		var device, label string
		var received int64
		var raw []byte
		if err = rows.Scan(&device, &label, &received, &raw); err != nil {
			return nil, false, err
		}
		var sample telemetry.Record
		if err = json.Unmarshal(raw, &sample); err != nil {
			return nil, false, err
		}
		if sample.Device != device || sample.Version != 1 {
			continue
		}
		for _, peer := range sample.Peers {
			remote, err := netip.ParseAddrPort(peer.Remote)
			if err != nil || remote.Port() == 0 {
				continue
			}
			ip := remote.Addr().Unmap().String()
			var closest honeyEvent
			best := 5 * time.Minute
			for _, e := range index[ip] {
				if gap := sample.Observed.Sub(e.Timestamp).Abs(); gap <= best {
					closest = e
					best = gap
				}
			}
			identity := peer.Started
			if identity == "" {
				identity = sample.EventID
			}
			key := pair{device, ip, identity, peer.PID, closest}
			if closest.Timestamp.IsZero() || seen[key] {
				continue
			}
			seen[key] = true
			if len(result) >= 100 {
				return result, true, nil
			}
			m := liveMatch{"", device, label, sample.EventID, sample.Observed, time.Unix(received, 0).UTC(), peer, closest, sample.Partial, sample.Truncated}
			m.ID = digest(m)
			result = append(result, m)
		}
	}
	return result, false, rows.Err()
}
