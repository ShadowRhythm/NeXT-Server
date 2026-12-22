package nextserver

import (
	"context"
	"errors"
	"io"
	"regexp"
	"syscall"
	"testing"
	"time"

	"github.com/The-NeXT-Project/NeXT-Server/adapter"
	"github.com/The-NeXT-Project/NeXT-Server/api/serverv1"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

type sentReport struct {
	id      string
	traffic map[int][2]int64
}

// trafficOutbox wires an outbox to a real user table and a fake panel that
// answers with the errors in answers, one per request, then nil.
func trafficOutbox(table *userTable, answers ...error) (*reportOutbox[adapter.UserTraffic], *[]sentReport) {
	var sent []sentReport
	outbox := &reportOutbox[adapter.UserTraffic]{
		name:    "traffic",
		logger:  log.NewNOPFactory().Logger(),
		collect: table.collectTraffic,
		restore: table.restoreTraffic,
		send: func(_ context.Context, reportID string, items []adapter.UserTraffic) error {
			sent = append(sent, sentReport{reportID, trafficOf(items)})
			if len(answers) == 0 {
				return nil
			}
			answer := answers[0]
			answers = answers[1:]
			return answer
		},
	}
	return outbox, &sent
}

var timeout = E.Cause(context.DeadlineExceeded, "POST /users/traffic")

func TestReportOutboxResendsAFailedBatchUnchanged(t *testing.T) {
	table := newUserTable(context.Background())
	table.update([]adapter.User{{ID: 1}, {ID: 2}}, 0)
	outbox, sent := trafficOutbox(table, timeout, &serverv1.Error{Status: 504})
	now := time.Unix(1_700_000_000, 0)
	outbox.now = func() time.Time { return now }
	ctx := context.Background()

	table.get(1).upload.Add(5)
	if outbox.flush(ctx) == nil {
		t.Fatal("a timeout was not reported")
	}
	if !outbox.pending() {
		t.Fatal("the failed batch was not kept")
	}
	// Traffic that arrives meanwhile waits at its source, and the batch
	// goes again as it was once backoff elapses.
	table.get(1).upload.Add(7)
	table.get(2).download.Add(3)
	now = now.Add(defaultMinBackoff)
	if outbox.flush(ctx) == nil {
		t.Fatal("a gateway timeout was not reported")
	}
	now = now.Add(2 * defaultMinBackoff)
	if err := outbox.flush(ctx); err != nil {
		t.Fatal(err)
	}
	if outbox.pending() {
		t.Fatal("a delivered batch is still pending")
	}

	if len(*sent) != 4 {
		t.Fatalf("sent %d reports, want 3 attempts of the first batch and the new one: %v", len(*sent), *sent)
	}
	first := (*sent)[0]
	for _, attempt := range (*sent)[1:3] {
		if attempt.id != first.id || len(attempt.traffic) != 1 || attempt.traffic[1] != [2]int64{5, 0} {
			t.Fatalf("the resend changed: %+v, first %+v", attempt, first)
		}
	}
	// Once the pending batch is through, the new traffic goes in a new batch.
	next := (*sent)[3]
	if next.id == first.id || next.traffic[1] != [2]int64{7, 0} || next.traffic[2] != [2]int64{0, 3} {
		t.Fatalf("new batch: %+v", next)
	}
	if err := outbox.flush(ctx); err != nil || len(*sent) != 4 {
		t.Fatal("an idle flush sent something: ", *sent)
	}
}

// A 4xx means the panel recorded nothing, so the counts go back and travel
// in a fresh batch, instead of a refused batch blocking all later ones.
func TestReportOutboxReturnsARefusedBatch(t *testing.T) {
	for _, status := range []int{400, 401, 403, 429} {
		table := newUserTable(context.Background())
		table.update([]adapter.User{{ID: 1}}, 0)
		refusal := E.Cause(&serverv1.Error{Status: status, Code: "invalid_body"}, "POST /users/traffic")
		outbox, sent := trafficOutbox(table, refusal)
		now := time.Unix(1_700_000_000, 0)
		outbox.now = func() time.Time { return now }
		ctx := context.Background()

		table.get(1).upload.Add(5)
		if err := outbox.flush(ctx); !adapter.IsRefused(err) {
			t.Fatalf("%d: refusal lost: %v", status, err)
		}
		if outbox.pending() {
			t.Fatalf("%d: a refused batch is kept for resending", status)
		}
		table.get(1).upload.Add(2)
		now = now.Add(defaultMinBackoff)
		if err := outbox.flush(ctx); err != nil {
			t.Fatal(err)
		}
		if len(*sent) != 2 || (*sent)[1].id == (*sent)[0].id || (*sent)[1].traffic[1] != [2]int64{7, 0} {
			t.Fatalf("%d: after a refusal: %+v", status, *sent)
		}
	}
}

// A refused batch for a user dropped meanwhile is not lost either.
func TestReportOutboxReturnsTrafficOfARemovedUser(t *testing.T) {
	table := newUserTable(context.Background())
	table.update([]adapter.User{{ID: 1}}, 0)
	outbox, sent := trafficOutbox(table, &serverv1.Error{Status: 403})
	now := time.Unix(1_700_000_000, 0)
	outbox.now = func() time.Time { return now }
	table.get(1).download.Add(9)
	table.update(nil, 0)
	outbox.flush(context.Background())
	now = now.Add(defaultMinBackoff)
	if err := outbox.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 2 || (*sent)[1].traffic[1] != [2]int64{0, 9} {
		t.Fatal("traffic of a removed user lost after a refusal: ", *sent)
	}
}

func TestReportOutboxDetectLogs(t *testing.T) {
	auditor := newAuditor()
	var sent [][]adapter.DetectLog
	var ids []string
	answers := []error{errors.New("connection reset"), nil}
	now := time.Unix(1_700_000_000, 0)
	outbox := &reportOutbox[adapter.DetectLog]{
		name:    "detect log",
		logger:  log.NewNOPFactory().Logger(),
		collect: auditor.collect,
		restore: auditor.restore,
		now:     func() time.Time { return now },
		send: func(_ context.Context, reportID string, items []adapter.DetectLog) error {
			sent = append(sent, items)
			ids = append(ids, reportID)
			answer := answers[0]
			answers = answers[1:]
			return answer
		},
	}
	auditor.record(1, 1)
	outbox.flush(context.Background())
	// A hit recorded again while the batch is pending is not merged into it.
	auditor.record(1, 1)
	auditor.record(2, 1)
	answers = append(answers, nil)
	now = now.Add(defaultMinBackoff)
	if err := outbox.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 3 || ids[0] != ids[1] || len(sent[1]) != 1 || ids[2] == ids[0] || len(sent[2]) != 2 {
		t.Fatalf("sent %v under %v", sent, ids)
	}
}

func TestReportOutboxBackoffAndCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var (
		attempts int
		restored int
		pending  = []int{1, 2, 3, 4, 5}
		failErr  = errors.New("temporary failure")
	)
	outbox := &reportOutbox[int]{
		name:       "test",
		logger:     log.NewNOPFactory().Logger(),
		now:        func() time.Time { return now },
		maxItems:   3,
		minBackoff: 10 * time.Second,
		maxBackoff: 30 * time.Second,
		collect: func() []int {
			out := pending
			pending = nil
			return out
		},
		restore: func(items []int) {
			restored = len(items)
		},
		send: func(_ context.Context, _ string, items []int) error {
			attempts++
			if len(items) != 3 {
				t.Fatalf("expected capped batch of 3, got %d", len(items))
			}
			return failErr
		},
	}
	ctx := context.Background()
	if err := outbox.flush(ctx); err == nil || attempts != 1 {
		t.Fatalf("first attempt: attempts=%d err=%v", attempts, err)
	}
	// First transient failure retries immediately on next push tick.
	if err := outbox.flush(ctx); err == nil || attempts != 2 {
		t.Fatalf("second attempt: attempts=%d err=%v", attempts, err)
	}
	// Within 10s backoff window after 2nd failure: skipped.
	now = now.Add(9 * time.Second)
	if err := outbox.flush(ctx); err != nil || attempts != 2 {
		t.Fatalf("expected skip during 10s backoff, attempts=%d err=%v", attempts, err)
	}
	// After 10s: attempt 3 runs, next backoff is 20s.
	now = now.Add(time.Second)
	if err := outbox.flush(ctx); err == nil || attempts != 3 {
		t.Fatalf("third attempt: attempts=%d err=%v", attempts, err)
	}
	now = now.Add(19 * time.Second)
	if err := outbox.flush(ctx); err != nil || attempts != 3 {
		t.Fatalf("expected skip during 20s backoff, attempts=%d err=%v", attempts, err)
	}
	// forceFlush bypasses backoff.
	failErr = &serverv1.Error{Status: 400}
	if err := outbox.forceFlush(ctx); !adapter.IsRefused(err) || attempts != 4 {
		t.Fatalf("forceFlush attempt: attempts=%d err=%v", attempts, err)
	}
	if restored != 3 {
		t.Fatalf("expected restored capped to 3, got %d", restored)
	}
	// After repeated failures, backoff is capped at maxBackoff (30s).
	if got := outbox.backoffDuration(5); got != 30*time.Second {
		t.Fatalf("expected backoff capped at 30s, got %v", got)
	}
}

func TestReportIDs(t *testing.T) {
	format := regexp.MustCompile(`^[0-9a-f]{32}$`)
	seen := make(map[string]bool)
	for range 1000 {
		id := newReportID()
		if !format.MatchString(id) || seen[id] {
			t.Fatal("bad or repeated report ID: ", id)
		}
		seen[id] = true
	}
}

type errorRecorder struct {
	log.ContextLogger
	messages []string
}

func (r *errorRecorder) Error(args ...any) {
	r.messages = append(r.messages, F.ToString(args...))
}

func TestLogErrorReportsTimeoutsAndResets(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	recorder := &errorRecorder{ContextLogger: log.NewNOPFactory().Logger()}
	srv := &Server{ctx: ctx, logger: recorder}

	srv.logError("report traffic", E.Cause(context.DeadlineExceeded, "POST /users/traffic"))
	srv.logError("report traffic", E.Cause(io.EOF, "POST /users/traffic"))
	srv.logError("report traffic", E.Cause(syscall.ECONNRESET, "POST /users/traffic"))
	srv.logError("report traffic", context.Canceled)

	if len(recorder.messages) != 3 {
		t.Fatalf("expected 3 runtime errors logged, got %d: %v", len(recorder.messages), recorder.messages)
	}

	cancel()
	srv.logError("report traffic", io.EOF)
	if len(recorder.messages) != 3 {
		t.Fatalf("expected shutdown errors to be suppressed, got %v", recorder.messages)
	}
}
