// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mattermost/mattermost/server/public/shared/mlog"
)

const (
	sleepWakeWebhookURLEnv    = "OCTOGEE_SLEEP_WAKE_WEBHOOK_URL"
	sleepWakeWebhookSecretEnv = "OCTOGEE_SLEEP_WAKE_WEBHOOK_SECRET"

	sleepWakeSignatureHeader = "X-Octogee-Wake-Signature"
	sleepWakeTimestampHeader = "X-Octogee-Wake-Timestamp"

	defaultSleepWakeQueueSize       = 1024
	defaultSleepWakeWorkers         = 4
	defaultSleepWakeRequestTimeout  = 3 * time.Second
	defaultSleepWakeShutdownTimeout = 2 * time.Second
	defaultSleepWakeMaxAttempts     = 3
	defaultSleepWakeRetryBaseDelay  = 100 * time.Millisecond
	defaultSleepWakeRetryMaxDelay   = 1 * time.Second
	defaultSleepWakeDropLogStep     = 100
	defaultSleepWakeFailLogStep     = 50
	maxSleepWakeResponseDrainBytes  = 4096

	sleepWakeFailCategoryTimeout         = "timeout"
	sleepWakeFailCategoryRedirectBlocked = "redirect_blocked"
	sleepWakeFailCategoryNetworkError    = "network_error"
	sleepWakeFailCategoryHTTPStatus      = "http_status"
)

type sleepWakeEventType string

const (
	sleepWakeEventPosted        sleepWakeEventType = "posted"
	sleepWakeEventPostEdited    sleepWakeEventType = "post_edited"
	sleepWakeEventReactionAdded sleepWakeEventType = "reaction_added"
)

func (e sleepWakeEventType) isValid() bool {
	switch e {
	case sleepWakeEventPosted, sleepWakeEventPostEdited, sleepWakeEventReactionAdded:
		return true
	default:
		return false
	}
}

// sleepWakePayload is strictly metadata-only by construction: no message body,
// no usernames, no email addresses, no emoji names, no attachments, and no tokens.
type sleepWakePayload struct {
	ChannelID    string             `json:"channelId"`
	PostID       string             `json:"postId"`
	Event        sleepWakeEventType `json:"event"`
	OccurredAtMs int64              `json:"occurredAtMs"`
}

type sleepWakeWarnLogger interface {
	Warn(msg string, fields ...mlog.Field)
}

type sleepWakeWebhookConfig struct {
	URL             string
	Secret          string
	QueueSize       int
	Workers         int
	RequestTimeout  time.Duration
	ShutdownTimeout time.Duration
	MaxAttempts     int
	RetryBaseDelay  time.Duration
	RetryMaxDelay   time.Duration
	DropLogStep     uint64
	FailLogStep     uint64
	Transport       http.RoundTripper
	Client          *http.Client
	Now             func() time.Time
}

type sleepWakeWebhookEmitter struct {
	endpoint        string
	secret          string
	client          *http.Client
	logger          sleepWakeWarnLogger
	now             func() time.Time
	queueSize       int
	requestTimeout  time.Duration
	shutdownTimeout time.Duration
	maxAttempts     int
	retryBaseDelay  time.Duration
	retryMaxDelay   time.Duration
	dropLogStep     uint64
	failLogStep     uint64

	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.RWMutex
	closed    bool
	queue     chan sleepWakePayload
	closeOnce sync.Once
	wg        sync.WaitGroup

	dropped   atomic.Uint64
	abandoned atomic.Uint64
	delivered atomic.Uint64
	failed    atomic.Uint64
}

func newSleepWakeWebhookEmitterFromEnv(logger *mlog.Logger) *sleepWakeWebhookEmitter {
	var warnLog sleepWakeWarnLogger
	if logger != nil {
		warnLog = logger
	}
	return newSleepWakeWebhookEmitter(sleepWakeWebhookConfig{
		URL:    os.Getenv(sleepWakeWebhookURLEnv),
		Secret: os.Getenv(sleepWakeWebhookSecretEnv),
	}, warnLog)
}

func newSleepWakeWebhookEmitter(cfg sleepWakeWebhookConfig, logger sleepWakeWarnLogger) *sleepWakeWebhookEmitter {
	rawURL := strings.TrimSpace(cfg.URL)
	if rawURL == "" {
		return nil
	}

	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || strings.TrimSpace(parsed.Hostname()) == "" {
		if logger != nil {
			logger.Warn("Ignoring invalid OCTOGEE_SLEEP_WAKE_WEBHOOK_URL; metadata-only sleep-wake webhook disabled")
		}
		return nil
	}

	trimmedSecret := strings.TrimSpace(cfg.Secret)
	if cfg.Secret != "" && trimmedSecret == "" {
		if logger != nil {
			logger.Warn("Ignoring whitespace-only OCTOGEE_SLEEP_WAKE_WEBHOOK_SECRET; metadata-only sleep-wake webhook disabled")
		}
		return nil
	}

	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = defaultSleepWakeQueueSize
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = defaultSleepWakeWorkers
	}
	requestTimeout := cfg.RequestTimeout
	if requestTimeout <= 0 {
		requestTimeout = defaultSleepWakeRequestTimeout
	}
	shutdownTimeout := cfg.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = defaultSleepWakeShutdownTimeout
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultSleepWakeMaxAttempts
	}
	retryBaseDelay := cfg.RetryBaseDelay
	if retryBaseDelay <= 0 {
		retryBaseDelay = defaultSleepWakeRetryBaseDelay
	}
	retryMaxDelay := cfg.RetryMaxDelay
	if retryMaxDelay <= 0 {
		retryMaxDelay = defaultSleepWakeRetryMaxDelay
	}
	if retryMaxDelay < retryBaseDelay {
		retryMaxDelay = retryBaseDelay
	}
	dropLogStep := cfg.DropLogStep
	if dropLogStep == 0 {
		dropLogStep = defaultSleepWakeDropLogStep
	}
	failLogStep := cfg.FailLogStep
	if failLogStep == 0 {
		failLogStep = defaultSleepWakeFailLogStep
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	client := cfg.Client
	if client == nil {
		transport := cfg.Transport
		if transport == nil {
			transport = &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   requestTimeout,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          workers * 2,
				MaxIdleConnsPerHost:   workers * 2,
				IdleConnTimeout:       60 * time.Second,
				TLSHandshakeTimeout:   requestTimeout,
				ExpectContinueTimeout: 1 * time.Second,
			}
		}
		client = &http.Client{
			Transport: transport,
			Timeout:   requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	e := &sleepWakeWebhookEmitter{
		endpoint:        parsed.String(),
		secret:          trimmedSecret,
		client:          client,
		logger:          logger,
		now:             nowFn,
		queueSize:       queueSize,
		requestTimeout:  requestTimeout,
		shutdownTimeout: shutdownTimeout,
		maxAttempts:     maxAttempts,
		retryBaseDelay:  retryBaseDelay,
		retryMaxDelay:   retryMaxDelay,
		dropLogStep:     dropLogStep,
		failLogStep:     failLogStep,
		ctx:             ctx,
		cancel:          cancel,
		queue:           make(chan sleepWakePayload, queueSize),
	}

	e.wg.Add(workers)
	for range workers {
		go e.worker()
	}

	return e
}

func signSleepWakeWebhook(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (e *sleepWakeWebhookEmitter) Emit(channelID, postID string, event sleepWakeEventType) bool {
	if e == nil || channelID == "" || postID == "" || !event.isValid() {
		return false
	}

	payload := sleepWakePayload{
		ChannelID:    channelID,
		PostID:       postID,
		Event:        event,
		OccurredAtMs: e.now().UTC().UnixMilli(),
	}

	e.mu.RLock()
	if e.closed {
		e.mu.RUnlock()
		return false
	}

	select {
	case e.queue <- payload:
		e.mu.RUnlock()
		return true
	default:
		e.mu.RUnlock()
		dropped := e.dropped.Add(1)
		if e.logger != nil && (dropped == 1 || dropped%e.dropLogStep == 0) {
			e.logger.Warn("Sleep-wake webhook queue full; dropping metadata-only wake event",
				mlog.String("event", string(event)),
				mlog.Int("queue_capacity", e.queueSize),
				mlog.Uint("dropped_total", dropped),
			)
		}
		return false
	}
}

func (e *sleepWakeWebhookEmitter) worker() {
	defer e.wg.Done()
	for payload := range e.queue {
		if e.ctx.Err() != nil {
			e.abandoned.Add(1)
			continue
		}
		e.deliver(payload)
	}
}

func (e *sleepWakeWebhookEmitter) retryDelay(attempt int) time.Duration {
	delay := e.retryBaseDelay << (attempt - 1)
	if delay <= 0 || delay > e.retryMaxDelay {
		delay = e.retryMaxDelay
	}
	half := delay / 2
	if half <= 0 {
		return delay
	}
	return half + time.Duration(rand.Int64N(int64(half)+1))
}

func isRetryableSleepWakeError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, http.ErrUseLastResponse) {
		return false
	}
	return true
}

func isRetryableSleepWakeStatus(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests || statusCode >= http.StatusInternalServerError
}

func (e *sleepWakeWebhookEmitter) deliver(payload sleepWakePayload) {
	body, err := json.Marshal(payload)
	if err != nil {
		e.recordFailure(payload.Event, 0, classifySleepWakeDeliveryError(err))
		return
	}

	var lastStatus int
	lastCategory := sleepWakeFailCategoryNetworkError

	for attempt := 0; attempt < e.maxAttempts; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(e.retryDelay(attempt))
			select {
			case <-timer.C:
			case <-e.ctx.Done():
				timer.Stop()
				e.recordFailure(payload.Event, lastStatus, lastCategory)
				return
			}
		}

		statusCode, category, retryable, delivered := e.deliverOnce(body)
		if delivered {
			e.delivered.Add(1)
			return
		}
		lastStatus = statusCode
		lastCategory = category
		if !retryable || attempt+1 >= e.maxAttempts || e.ctx.Err() != nil {
			e.recordFailure(payload.Event, lastStatus, lastCategory)
			return
		}
	}
}

func (e *sleepWakeWebhookEmitter) deliverOnce(body []byte) (statusCode int, category string, retryable bool, delivered bool) {
	reqCtx, cancel := context.WithTimeout(e.ctx, e.requestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, classifySleepWakeDeliveryError(err), false, false
	}
	req.Header.Set("Content-Type", "application/json")
	if e.secret != "" {
		timestamp := strconv.FormatInt(e.now().UTC().UnixMilli(), 10)
		req.Header.Set(sleepWakeTimestampHeader, timestamp)
		req.Header.Set(sleepWakeSignatureHeader, signSleepWakeWebhook(e.secret, timestamp, body))
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return 0, classifySleepWakeDeliveryError(err), isRetryableSleepWakeError(err), false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSleepWakeResponseDrainBytes))
	_ = resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return resp.StatusCode, classifySleepWakeHTTPStatus(resp.StatusCode), isRetryableSleepWakeStatus(resp.StatusCode), false
	}
	return resp.StatusCode, "", false, true
}

func classifySleepWakeDeliveryError(err error) string {
	if err == nil {
		return sleepWakeFailCategoryNetworkError
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return sleepWakeFailCategoryTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return sleepWakeFailCategoryTimeout
	}
	if errors.Is(err, http.ErrUseLastResponse) {
		return sleepWakeFailCategoryRedirectBlocked
	}
	return sleepWakeFailCategoryNetworkError
}

func classifySleepWakeHTTPStatus(statusCode int) string {
	if statusCode >= http.StatusMultipleChoices && statusCode < http.StatusBadRequest {
		return sleepWakeFailCategoryRedirectBlocked
	}
	return sleepWakeFailCategoryHTTPStatus
}

// recordFailure intentionally logs only a sanitized failure category and
// optional HTTP status code — never raw error strings or *url.Error values,
// which can embed the webhook URL path, userinfo, or query-string credentials.
func (e *sleepWakeWebhookEmitter) recordFailure(event sleepWakeEventType, statusCode int, failureCategory string) {
	failed := e.failed.Add(1)
	if e.logger == nil || (failed != 1 && failed%e.failLogStep != 0) {
		return
	}
	fields := []mlog.Field{
		mlog.String("event", string(event)),
		mlog.String("failure_category", failureCategory),
		mlog.Uint("failed_total", failed),
	}
	if statusCode > 0 {
		fields = append(fields, mlog.Int("status_code", statusCode))
	}
	e.logger.Warn("Sleep-wake webhook delivery failed", fields...)
}

func (e *sleepWakeWebhookEmitter) Close() {
	if e == nil {
		return
	}
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		close(e.queue)
		e.mu.Unlock()

		done := make(chan struct{})
		go func() {
			e.wg.Wait()
			close(done)
		}()

		timer := time.NewTimer(e.shutdownTimeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			e.cancel()
			<-done
		}
		e.cancel()
		if abandoned := e.abandoned.Load(); abandoned > 0 && e.logger != nil {
			e.logger.Warn("Sleep-wake webhook shutdown abandoned queued events",
				mlog.Uint("abandoned_total", abandoned),
			)
		}
	})
}

func (e *sleepWakeWebhookEmitter) DroppedCount() uint64 {
	if e == nil {
		return 0
	}
	return e.dropped.Load()
}

func (e *sleepWakeWebhookEmitter) AbandonedCount() uint64 {
	if e == nil {
		return 0
	}
	return e.abandoned.Load()
}

func (e *sleepWakeWebhookEmitter) DeliveredCount() uint64 {
	if e == nil {
		return 0
	}
	return e.delivered.Load()
}

func (e *sleepWakeWebhookEmitter) FailedCount() uint64 {
	if e == nil {
		return 0
	}
	return e.failed.Load()
}

func (a *App) emitSleepWakeEvent(channelID, postID string, event sleepWakeEventType) {
	if a == nil || a.Srv() == nil || a.Srv().sleepWakeWebhook == nil {
		return
	}
	a.Srv().sleepWakeWebhook.Emit(channelID, postID, event)
}
