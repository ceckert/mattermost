// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/shared/mlog"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func httpResponse(statusCode int, headers http.Header) *http.Response {
	if headers == nil {
		headers = make(http.Header)
	}
	return &http.Response{
		StatusCode: statusCode,
		Header:     headers,
		Body:       io.NopCloser(strings.NewReader("")),
	}
}

type recordingSleepWakeLogger struct {
	mu       sync.Mutex
	messages []string
	fields   [][]mlog.Field
}

func (l *recordingSleepWakeLogger) Warn(msg string, fields ...mlog.Field) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.messages = append(l.messages, msg)
	cp := make([]mlog.Field, len(fields))
	copy(cp, fields)
	l.fields = append(l.fields, cp)
}

func (l *recordingSleepWakeLogger) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.messages)
}

func (l *recordingSleepWakeLogger) snapshot() ([]string, [][]mlog.Field) {
	l.mu.Lock()
	defer l.mu.Unlock()
	msgs := append([]string(nil), l.messages...)
	fields := make([][]mlog.Field, len(l.fields))
	for i, fs := range l.fields {
		fields[i] = append([]mlog.Field(nil), fs...)
	}
	return msgs, fields
}

type capturedSleepWakeRequest struct {
	method      string
	url         string
	contentType string
	signature   string
	timestamp   string
	headers     http.Header
	body        []byte
}

func TestSleepWakeWebhookDisabledByDefault(t *testing.T) {
	t.Run("unset URL returns nil emitter and App emit is a no-op", func(t *testing.T) {
		t.Setenv(sleepWakeWebhookURLEnv, "")
		t.Setenv(sleepWakeWebhookSecretEnv, "unused-secret")

		emitter := newSleepWakeWebhookEmitterFromEnv(nil)
		require.Nil(t, emitter)

		app := &App{ch: &Channels{srv: &Server{}}}
		app.emitSleepWakeEvent("ch_private_dm", "post_1", sleepWakeEventPosted)
		var nilApp *App
		nilApp.emitSleepWakeEvent("ch_private_dm", "post_1", sleepWakeEventPosted)
	})

	t.Run("invalid URL logs warning and disables emitter safely", func(t *testing.T) {
		for _, rawURL := range []string{
			"not-a-url",
			"ftp://internal.cluster/wake",
			"http://",
			"://bad",
			"https://:8080/hook",
			"http://:80/wake",
		} {
			logger := &recordingSleepWakeLogger{}
			emitter := newSleepWakeWebhookEmitter(sleepWakeWebhookConfig{
				URL:    rawURL,
				Secret: "super-secret-value",
			}, logger)
			require.Nil(t, emitter, "expected nil emitter for URL %q", rawURL)
			require.Equal(t, 1, logger.count())
		}
	})

	t.Run("whitespace-only signing secret fails config validation instead of emitting unsigned requests", func(t *testing.T) {
		for _, badSecret := range []string{" ", "   ", "\t\n "} {
			var hits atomic.Int32
			logger := &recordingSleepWakeLogger{}
			emitter := newSleepWakeWebhookEmitter(sleepWakeWebhookConfig{
				URL:    "https://wake-relay.internal/hooks/wake",
				Secret: badSecret,
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					hits.Add(1)
					return httpResponse(http.StatusOK, nil), nil
				}),
			}, logger)
			require.Nil(t, emitter, "expected nil emitter for whitespace-only secret %q", badSecret)
			require.Equal(t, 1, logger.count())
			require.Equal(t, int32(0), hits.Load())
		}
	})
}

func TestSleepWakeWebhookMetadataOnlyAndNoPII(t *testing.T) {
	var mu sync.Mutex
	var captured []capturedSleepWakeRequest

	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		mu.Lock()
		captured = append(captured, capturedSleepWakeRequest{
			method:      r.Method,
			url:         r.URL.String(),
			contentType: r.Header.Get("Content-Type"),
			signature:   r.Header.Get(sleepWakeSignatureHeader),
			timestamp:   r.Header.Get(sleepWakeTimestampHeader),
			headers:     r.Header.Clone(),
			body:        body,
		})
		mu.Unlock()
		return httpResponse(http.StatusAccepted, nil), nil
	})

	fixedNow := time.UnixMilli(1798216900123).UTC()
	emitter := newSleepWakeWebhookEmitter(sleepWakeWebhookConfig{
		URL:       "http://fleet-controller.octogee.svc.cluster.local/internal/wake",
		Workers:   1,
		Transport: transport,
		Now:       func() time.Time { return fixedNow },
	}, nil)
	require.NotNil(t, emitter)

	app := &App{
		ch: &Channels{
			srv: &Server{
				sleepWakeWebhook: emitter,
			},
		},
	}

	// Simulate rich Mattermost post/reaction objects containing sensitive body, username, email, and token.
	sensitivePost := &model.Post{
		Id:        "post_secret_1",
		ChannelId: "ch_coach_dm_1",
		UserId:    "user_alice_1",
		Message:   "TOP_SECRET_MESSAGE_BODY alice@example.com ogk_live_secret_token",
	}
	sensitivePost.AddProp("override_username", "alice_sensitive_username")

	sensitiveReaction := &model.Reaction{
		UserId:    "user_alice_1",
		PostId:    sensitivePost.Id,
		ChannelId: sensitivePost.ChannelId,
		EmojiName: "secret_emoji_name",
	}

	app.emitSleepWakeEvent(sensitivePost.ChannelId, sensitivePost.Id, sleepWakeEventPosted)
	app.emitSleepWakeEvent(sensitivePost.ChannelId, sensitivePost.Id, sleepWakeEventPostEdited)
	app.emitSleepWakeEvent(sensitiveReaction.ChannelId, sensitiveReaction.PostId, sleepWakeEventReactionAdded)

	// Invalid inputs must be silently ignored.
	require.False(t, emitter.Emit("", "post_1", sleepWakeEventPosted))
	require.False(t, emitter.Emit("ch_1", "", sleepWakeEventPosted))
	require.False(t, emitter.Emit("ch_1", "post_1", sleepWakeEventType("deleted")))

	emitter.Close()

	require.Equal(t, uint64(3), emitter.DeliveredCount())
	require.Equal(t, uint64(0), emitter.DroppedCount())
	require.Equal(t, uint64(0), emitter.FailedCount())

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, captured, 3)

	expectedEvents := []string{"posted", "post_edited", "reaction_added"}
	for i, req := range captured {
		require.Equal(t, http.MethodPost, req.method)
		require.Equal(t, "http://fleet-controller.octogee.svc.cluster.local/internal/wake", req.url)
		require.Equal(t, "application/json", req.contentType)
		// Unsigned when secret is unset.
		require.Empty(t, req.signature)
		require.Empty(t, req.timestamp)
		require.Empty(t, req.headers.Get("Authorization"))
		require.Empty(t, req.headers.Get("Cookie"))

		// Strictly 4 allowed metadata keys — zero message text, zero usernames, zero PII, zero tokens.
		var raw map[string]any
		require.NoError(t, json.Unmarshal(req.body, &raw))
		require.Len(t, raw, 4)
		require.Equal(t, "ch_coach_dm_1", raw["channelId"])
		require.Equal(t, "post_secret_1", raw["postId"])
		require.Equal(t, expectedEvents[i], raw["event"])
		require.Equal(t, float64(fixedNow.UnixMilli()), raw["occurredAtMs"])

		rawStr := string(req.body)
		require.NotContains(t, rawStr, "TOP_SECRET_MESSAGE_BODY")
		require.NotContains(t, rawStr, "alice@example.com")
		require.NotContains(t, rawStr, "alice_sensitive_username")
		require.NotContains(t, rawStr, "user_alice_1")
		require.NotContains(t, rawStr, "ogk_live_secret_token")
		require.NotContains(t, rawStr, "secret_emoji_name")
	}
}

func TestSleepWakeWebhookHMACSignature(t *testing.T) {
	const testSecret = "octogee-wake-hmac-test-secret-0123456789"
	fixedNow := time.UnixMilli(1798217000456).UTC()

	var mu sync.Mutex
	var got capturedSleepWakeRequest

	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		mu.Lock()
		got = capturedSleepWakeRequest{
			signature: r.Header.Get(sleepWakeSignatureHeader),
			timestamp: r.Header.Get(sleepWakeTimestampHeader),
			headers:   r.Header.Clone(),
			body:      body,
		}
		mu.Unlock()
		return httpResponse(http.StatusOK, nil), nil
	})

	t.Setenv(sleepWakeWebhookURLEnv, "https://wake-relay.internal/hooks/wake")
	t.Setenv(sleepWakeWebhookSecretEnv, "  "+testSecret+"\n")

	emitter := newSleepWakeWebhookEmitterFromEnv(nil)
	require.NotNil(t, emitter)
	emitter.client.Transport = transport
	emitter.now = func() time.Time { return fixedNow }

	require.True(t, emitter.Emit("ch_dm_42", "post_99", sleepWakeEventPosted))
	emitter.Close()

	require.Equal(t, uint64(1), emitter.DeliveredCount())

	mu.Lock()
	defer mu.Unlock()

	expectedTS := strconv.FormatInt(fixedNow.UnixMilli(), 10)
	require.Equal(t, expectedTS, got.timestamp)

	mac := hmac.New(sha256.New, []byte(testSecret))
	mac.Write([]byte(expectedTS))
	mac.Write([]byte("."))
	mac.Write(got.body)
	expectedSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	require.Equal(t, expectedSig, got.signature)

	// Secret must never appear in raw body or headers.
	require.NotContains(t, string(got.body), testSecret)
	for _, vals := range got.headers {
		for _, v := range vals {
			require.NotContains(t, v, testSecret)
		}
	}
}

func TestSleepWakeWebhookDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits.Add(1)
		headers := make(http.Header)
		headers.Set("Location", "https://evil.example.invalid/steal")
		return httpResponse(http.StatusFound, headers), nil
	})

	logger := &recordingSleepWakeLogger{}
	emitter := newSleepWakeWebhookEmitter(sleepWakeWebhookConfig{
		URL:       "http://wake-relay.internal/wake",
		Secret:    "redirect-test-secret",
		Workers:   1,
		Transport: transport,
	}, logger)
	require.NotNil(t, emitter)

	require.True(t, emitter.Emit("ch_1", "post_1", sleepWakeEventPosted))
	emitter.Close()

	require.Equal(t, int32(1), hits.Load(), "redirect target must never be dialed")
	require.Equal(t, uint64(0), emitter.DeliveredCount())
	require.Equal(t, uint64(1), emitter.FailedCount())
	require.Equal(t, 1, logger.count())
}

func TestSleepWakeWebhookNonBlockingBoundedQueueDropsGracefully(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})

	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-release:
			return httpResponse(http.StatusOK, nil), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})

	logger := &recordingSleepWakeLogger{}
	emitter := newSleepWakeWebhookEmitter(sleepWakeWebhookConfig{
		URL:             "http://wake-relay.internal/wake",
		QueueSize:       2,
		Workers:         1,
		RequestTimeout:  2 * time.Second,
		ShutdownTimeout: 2 * time.Second,
		DropLogStep:     3,
		Transport:       transport,
	}, logger)
	require.NotNil(t, emitter)

	// First item is picked up by the single worker and blocks inside Transport.
	require.True(t, emitter.Emit("ch_1", "post_0", sleepWakeEventPosted))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for worker to start first delivery")
	}

	// Fill the 2-slot queue + send 5 overflow items; every Emit must return immediately.
	start := time.Now()
	accepted := 0
	dropped := 0
	for i := 1; i <= 7; i++ {
		if emitter.Emit("ch_1", "post_"+strconv.Itoa(i), sleepWakeEventPosted) {
			accepted++
		} else {
			dropped++
		}
	}
	elapsed := time.Since(start)
	require.Less(t, elapsed, 100*time.Millisecond, "Emit must never block when queue is full")
	require.Equal(t, 2, accepted)
	require.Equal(t, 5, dropped)
	require.Equal(t, uint64(5), emitter.DroppedCount())
	// DropLogStep=3 logs on drop #1 and drop #3.
	require.Equal(t, 2, logger.count())

	close(release)
	emitter.Close()

	require.Equal(t, uint64(3), emitter.DeliveredCount())
	require.Equal(t, uint64(5), emitter.DroppedCount())
	require.False(t, emitter.Emit("ch_1", "post_after_close", sleepWakeEventPosted))
}

func TestSleepWakeWebhookConcurrentEmitAndCloseCancelsHungRequest(t *testing.T) {
	started := make(chan struct{}, 1)

	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		return nil, r.Context().Err()
	})

	logger := &recordingSleepWakeLogger{}
	emitter := newSleepWakeWebhookEmitter(sleepWakeWebhookConfig{
		URL:             "http://wake-relay.internal/wake",
		QueueSize:       4,
		Workers:         1,
		RequestTimeout:  5 * time.Second,
		ShutdownTimeout: 50 * time.Millisecond,
		Transport:       transport,
	}, logger)
	require.NotNil(t, emitter)

	var enqueued atomic.Uint64
	require.True(t, emitter.Emit("ch_1", "post_hung", sleepWakeEventPosted))
	enqueued.Add(1)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for worker to start hung delivery")
	}

	// Fill 3 backlog slots deterministically so Close() must abandon queued events after canceling the hung request.
	for i := range 3 {
		require.True(t, emitter.Emit("ch_1", "post_backlog_"+strconv.Itoa(i), sleepWakeEventPosted))
		enqueued.Add(1)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 25 {
				if emitter.Emit("ch_1", "post_"+strconv.Itoa(j), sleepWakeEventPostEdited) {
					enqueued.Add(1)
				}
			}
		}()
	}

	closeStart := time.Now()
	emitter.Close()
	closeElapsed := time.Since(closeStart)
	wg.Wait()

	require.Less(t, closeElapsed, 500*time.Millisecond, "Close must cancel hung HTTP requests promptly")
	require.Equal(t, uint64(0), emitter.DeliveredCount())
	require.Equal(t, uint64(1), emitter.FailedCount(), "hung in-flight request should be recorded as failed")
	require.GreaterOrEqual(t, emitter.AbandonedCount(), uint64(3), "queued backlog events must be accounted as abandoned")
	require.Equal(t, enqueued.Load(), emitter.DeliveredCount()+emitter.FailedCount()+emitter.AbandonedCount(),
		"every enqueued event must be accounted across delivered + failed + abandoned")

	msgs, allFields := logger.snapshot()
	foundAbandonedLog := false
	for i, msg := range msgs {
		if strings.Contains(msg, "abandoned") {
			for _, f := range allFields[i] {
				if f.Key == "abandoned_total" && f.Integer == int64(emitter.AbandonedCount()) {
					foundAbandonedLog = true
				}
			}
		}
	}
	require.True(t, foundAbandonedLog, "shutdown timeout must log warning with exact abandoned_total")
}

func TestSleepWakeWebhookRetriesTransientFailuresWithFreshSignature(t *testing.T) {
	const testSecret = "retry-hmac-secret-987654"

	cases := []struct {
		name             string
		responses        []func(*http.Request) (*http.Response, error)
		expectedAttempts int
	}{
		{
			name: "network_error_then_202",
			responses: []func(*http.Request) (*http.Response, error){
				func(*http.Request) (*http.Response, error) {
					return nil, errors.New("temporary connection reset")
				},
				func(*http.Request) (*http.Response, error) {
					return httpResponse(http.StatusAccepted, nil), nil
				},
			},
			expectedAttempts: 2,
		},
		{
			name: "503_then_429_then_200",
			responses: []func(*http.Request) (*http.Response, error){
				func(*http.Request) (*http.Response, error) {
					return httpResponse(http.StatusServiceUnavailable, nil), nil
				},
				func(*http.Request) (*http.Response, error) {
					return httpResponse(http.StatusTooManyRequests, nil), nil
				},
				func(*http.Request) (*http.Response, error) {
					return httpResponse(http.StatusOK, nil), nil
				},
			},
			expectedAttempts: 3,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var clockMs atomic.Int64
			clockMs.Store(1798218000000)

			var mu sync.Mutex
			var attempts []capturedSleepWakeRequest

			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				mu.Lock()
				idx := len(attempts)
				attempts = append(attempts, capturedSleepWakeRequest{
					signature: r.Header.Get(sleepWakeSignatureHeader),
					timestamp: r.Header.Get(sleepWakeTimestampHeader),
					body:      body,
				})
				mu.Unlock()
				return tc.responses[idx](r)
			})

			logger := &recordingSleepWakeLogger{}
			emitter := newSleepWakeWebhookEmitter(sleepWakeWebhookConfig{
				URL:            "https://wake-relay.internal/hooks/wake",
				Secret:         testSecret,
				Workers:        1,
				MaxAttempts:    3,
				RetryBaseDelay: time.Millisecond,
				RetryMaxDelay:  5 * time.Millisecond,
				Transport:      transport,
				Now: func() time.Time {
					return time.UnixMilli(clockMs.Add(1000)).UTC()
				},
			}, logger)
			require.NotNil(t, emitter)

			require.True(t, emitter.Emit("ch_retry", "post_retry", sleepWakeEventPosted))
			emitter.Close()

			require.Equal(t, uint64(1), emitter.DeliveredCount())
			require.Equal(t, uint64(0), emitter.FailedCount())
			require.Equal(t, 0, logger.count())

			mu.Lock()
			defer mu.Unlock()
			require.Len(t, attempts, tc.expectedAttempts)

			var prevTS int64
			for i, a := range attempts {
				ts, err := strconv.ParseInt(a.timestamp, 10, 64)
				require.NoError(t, err)
				if i > 0 {
					require.Greater(t, ts, prevTS, "each retry must re-sign with a fresh timestamp")
				}
				prevTS = ts
				expectedSig := signSleepWakeWebhook(testSecret, a.timestamp, a.body)
				require.Equal(t, expectedSig, a.signature)
			}
		})
	}
}

func TestSleepWakeWebhookFailureLoggingRedactsURLAndCredentials(t *testing.T) {
	const (
		webhookURL = "https://wakeuser:super_secret_pass@wake-relay.internal/hooks/secret-path-token?api_key=super_secret_query"
		hmacSecret = "hmac-top-secret-value"
	)
	forbiddenSubstrings := []string{
		"wakeuser",
		"super_secret_pass",
		"secret-path-token",
		"super_secret_query",
		"wake-relay.internal",
		hmacSecret,
		"evil.example.invalid",
		"redirect_secret",
	}

	cases := []struct {
		name             string
		transport        roundTripFunc
		expectedCategory string
		expectedStatus   int
	}{
		{
			name: "network_error_from_transport_url_error",
			transport: func(r *http.Request) (*http.Response, error) {
				// http.Client.Do wraps this error in *url.Error containing the full request URL.
				return nil, errors.New("dial tcp: connection refused for " + r.URL.String())
			},
			expectedCategory: sleepWakeFailCategoryNetworkError,
		},
		{
			name: "timeout_from_deadline_exceeded",
			transport: func(r *http.Request) (*http.Response, error) {
				return nil, context.DeadlineExceeded
			},
			expectedCategory: sleepWakeFailCategoryTimeout,
		},
		{
			name: "redirect_blocked_3xx",
			transport: func(r *http.Request) (*http.Response, error) {
				headers := make(http.Header)
				headers.Set("Location", "https://evil.example.invalid/steal?token=redirect_secret")
				return httpResponse(http.StatusFound, headers), nil
			},
			expectedCategory: sleepWakeFailCategoryRedirectBlocked,
			expectedStatus:   http.StatusFound,
		},
		{
			name: "http_status_5xx",
			transport: func(r *http.Request) (*http.Response, error) {
				return httpResponse(http.StatusServiceUnavailable, nil), nil
			},
			expectedCategory: sleepWakeFailCategoryHTTPStatus,
			expectedStatus:   http.StatusServiceUnavailable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logger := &recordingSleepWakeLogger{}
			emitter := newSleepWakeWebhookEmitter(sleepWakeWebhookConfig{
				URL:            webhookURL,
				Secret:         hmacSecret,
				Workers:        1,
				RetryBaseDelay: time.Millisecond,
				RetryMaxDelay:  5 * time.Millisecond,
				Transport:      tc.transport,
			}, logger)
			require.NotNil(t, emitter)

			require.True(t, emitter.Emit("ch_1", "post_1", sleepWakeEventPosted))
			emitter.Close()

			require.Equal(t, uint64(0), emitter.DeliveredCount())
			require.Equal(t, uint64(1), emitter.FailedCount())
			require.Equal(t, 1, logger.count())

			msgs, allFields := logger.snapshot()
			require.Len(t, msgs, 1)
			require.Len(t, allFields, 1)

			var gotCategory string
			var gotStatus int64
			for _, f := range allFields[0] {
				if f.Key == "failure_category" {
					gotCategory = f.String
				}
				if f.Key == "status_code" {
					gotStatus = f.Integer
				}
				require.NotEqual(t, "error", f.Key, "raw error field must never be logged")
			}
			require.Equal(t, tc.expectedCategory, gotCategory)
			require.Equal(t, int64(tc.expectedStatus), gotStatus)

			serialized := fmt.Sprintf("%s %+v", msgs[0], allFields[0])
			for _, secret := range forbiddenSubstrings {
				require.NotContains(t, serialized, secret, "webhook credential or URL leaked into log output")
			}
		})
	}
}
