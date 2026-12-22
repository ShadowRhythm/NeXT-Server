package nextserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	defaultMaxReportItems = 100000
	defaultMinBackoff     = 10 * time.Second
	defaultMaxBackoff     = 10 * time.Minute
)

// reportOutbox delivers one kind of report (traffic, detect logs) to the
// panel, one batch at a time, so that a batch is never counted twice.
//
// Every batch gets a random report ID. When sending fails without an answer
// from the panel (a timeout, a reset connection, a 5xx from a proxy in front
// of it), the panel may well have recorded the batch already, so it stays
// pending and is sent again unchanged, with the same ID, on the next flush;
// the panel recognizes an ID it has recorded and answers that it is a
// duplicate. Nothing new is collected while a batch is pending: new counts
// keep accumulating at their source and are collected once it has gone
// through. Merging the failed batch back into the counters instead, as
// before, made the retry a different batch and billed the same bytes twice
// whenever the panel had committed the first.
//
// A refusal (a 4xx answer) is different: the panel validates and
// authenticates a report before recording any of it, so a refused batch was
// not recorded. It goes back to its source and travels in a later batch with
// a new ID. Sending it again unchanged could not succeed if the panel refuses
// it for its content, and would block the reports behind it for good.
//
// An outbox belongs to the push loop and, after the loop has stopped, to
// Close; it is not safe for concurrent use.
type reportOutbox[T any] struct {
	name   string
	logger log.ContextLogger
	// collect takes the counts gathered since the last batch.
	collect func() []T
	// restore puts back the counts of a refused batch.
	restore func([]T)
	send    func(ctx context.Context, reportID string, items []T) error

	now        func() time.Time
	maxItems   int
	minBackoff time.Duration
	maxBackoff time.Duration

	id    string
	items []T
	// failures counts the consecutive failed/refused attempts since the last success.
	failures    int
	nextAttempt time.Time
}

func (o *reportOutbox[T]) timeNow() time.Time {
	if o.now != nil {
		return o.now()
	}
	return time.Now()
}

func (o *reportOutbox[T]) itemLimit() int {
	if o.maxItems > 0 {
		return o.maxItems
	}
	return defaultMaxReportItems
}

func (o *reportOutbox[T]) backoffDuration(failures int) time.Duration {
	if failures <= 1 {
		// Retry a single transient failure on the next push tick.
		return 0
	}
	minBackoff := o.minBackoff
	if minBackoff <= 0 {
		minBackoff = defaultMinBackoff
	}
	maxBackoff := o.maxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}
	if maxBackoff < minBackoff {
		maxBackoff = minBackoff
	}
	delay := minBackoff
	for i := 2; i < failures; i++ {
		if delay >= maxBackoff/2 {
			return maxBackoff
		}
		delay *= 2
	}
	if delay > maxBackoff {
		return maxBackoff
	}
	return delay
}

func (o *reportOutbox[T]) capItems(items []T, stage string) []T {
	limit := o.itemLimit()
	if len(items) <= limit {
		return items
	}
	dropped := len(items) - limit
	o.logger.Warn(o.name, " ", stage, " exceeded limit ", limit, ", dropping ", dropped, " items")
	return items[:limit]
}

// flush sends the pending batch, if any, and then a new one if the pending
// batch went through and there is something new. It skips sending while an
// exponential backoff window after repeated failures is active.
func (o *reportOutbox[T]) flush(ctx context.Context) error {
	return o.flushWithMode(ctx, false)
}

// forceFlush bypasses any active retry backoff (used during graceful shutdown).
func (o *reportOutbox[T]) forceFlush(ctx context.Context) error {
	return o.flushWithMode(ctx, true)
}

func (o *reportOutbox[T]) flushWithMode(ctx context.Context, force bool) error {
	if !force && !o.nextAttempt.IsZero() && o.timeNow().Before(o.nextAttempt) {
		return nil
	}
	if o.items != nil {
		err := o.deliver(ctx)
		if err != nil {
			return err
		}
	}
	items := o.collect()
	if len(items) == 0 {
		return nil
	}
	limit := o.itemLimit()
	if len(items) > limit {
		overflow := items[limit:]
		items = items[:limit]
		if o.restore != nil {
			o.logger.Warn(o.name, " batch exceeded limit ", limit, ", deferring ", len(overflow), " items")
			o.restore(overflow)
		} else {
			o.logger.Warn(o.name, " batch exceeded limit ", limit, ", dropping ", len(overflow), " items")
		}
	}
	o.id, o.items = newReportID(), items
	return o.deliver(ctx)
}

func (o *reportOutbox[T]) deliver(ctx context.Context) error {
	err := o.send(ctx, o.id, o.items)
	switch {
	case err == nil:
		if o.failures > 0 {
			o.logger.Info(o.name, " batch ", o.id, " delivered after ", o.failures, " failed attempts")
		}
		o.id, o.items, o.failures, o.nextAttempt = "", nil, 0, time.Time{}
		return nil
	case adapter.IsRefused(err):
		o.failures++
		delay := o.backoffDuration(o.failures)
		if delay > 0 {
			o.nextAttempt = o.timeNow().Add(delay)
		} else {
			o.nextAttempt = time.Time{}
		}
		toRestore := o.capItems(o.items, "restore")
		o.restore(toRestore)
		o.id, o.items = "", nil
		return E.Cause(err, "refused; its counts go into the next batch")
	default:
		o.failures++
		delay := o.backoffDuration(o.failures)
		if delay > 0 {
			o.nextAttempt = o.timeNow().Add(delay)
			return E.Cause(err, "batch ", o.id, " kept for the next attempt (", o.failures, " failed, retry in ", delay, ")")
		}
		o.nextAttempt = time.Time{}
		return E.Cause(err, "batch ", o.id, " kept for the next attempt (", o.failures, " failed)")
	}
}

// pending reports whether a batch is waiting to be sent again.
func (o *reportOutbox[T]) pending() bool {
	return o.items != nil
}

// newReportID returns 32 random hex digits, unique enough that the panel
// never mistakes one batch for another.
func newReportID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}
