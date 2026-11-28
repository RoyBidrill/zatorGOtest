package netcheck

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestClassifyMediaRange(t *testing.T) {
	tests := []struct {
		name   string
		dns    bool
		tls    bool
		hasURL bool
		d16    *Download
		d64    *Download
		want   string
	}{
		{"dns", true, false, false, nil, nil, MediaDNS},
		{"tls only", false, true, false, nil, nil, MediaTLS},
		{"no tls", false, false, false, nil, nil, MediaNone},
		{"tiny", false, true, true, &Download{Size: 300, State: DLOK}, &Download{Size: 300, State: DLOK}, MediaTiny},
		{"midstream", false, true, true, &Download{Size: 16384, State: DLOK}, &Download{Size: 8000, State: DLCut}, MediaMidstream},
		{"play", false, true, true, &Download{Size: 16384, State: DLOK}, &Download{Size: 65536, State: DLOK}, MediaPlay},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyMediaRange(tc.dns, tc.tls, tc.hasURL, tc.d16, tc.d64)
			if got.Class != tc.want {
				t.Fatalf("class=%q want %q text=%q", got.Class, tc.want, got.Text)
			}
		})
	}
}

func TestLooksLikeGooglevideoMediaURL(t *testing.T) {
	ok := []string{
		"https://rr1---sn-abc.googlevideo.com/videoplayback?sig=abc&expire=1999999999",
	}
	bad := []string{"", "http://x", "https://www.youtube.com/", "ftp://gv", "https://fakegooglevideo.com/videoplayback?sig=x", "https://rr1.googlevideo.com/videoplayback?id=1"}
	for _, u := range ok {
		if !looksLikeGooglevideoMediaURL(u) {
			t.Errorf("want ok: %s", u)
		}
	}
	for _, u := range bad {
		if looksLikeGooglevideoMediaURL(u) {
			t.Errorf("want bad: %s", u)
		}
	}
}

func TestApplyMediaToResultMidstream(t *testing.T) {
	r := TargetResult{Verdict: VerdictOK, Text: "TLS ok"}
	applyMediaToResult(&r, MediaProbe{Class: MediaMidstream, Text: "cut"})
	if r.Verdict != VerdictFail || r.Media == nil || r.Media.Class != MediaMidstream {
		t.Fatalf("%+v", r)
	}
}

func TestApplyMediaUnknownDoesNotReportTLSAsMediaSuccess(t *testing.T) {
	r := TargetResult{Verdict: VerdictOK, Text: "TLS CDN отвечает"}
	applyMediaToResult(&r, MediaProbe{Class: MediaUnknown, Text: "Медиаданные не получены"})
	if r.Verdict != VerdictUnknown || r.Text != "Медиаданные не получены" {
		t.Fatalf("unknown media result = %+v", r)
	}
}

func TestApplyMediaPlayOverridesFailedCDNRootProbe(t *testing.T) {
	r := TargetResult{Verdict: VerdictFail, Text: "CDN root timed out"}
	applyMediaToResult(&r, MediaProbe{Class: MediaPlay, Text: "Media OK"})
	if r.Verdict != VerdictOK || r.Text != "Media OK" {
		t.Fatalf("media success should be authoritative: %+v", r)
	}
}

func TestAllMediaVersionsHaveNetworkFailure(t *testing.T) {
	if !allMediaVersionsHaveNetworkFailure(VersionDetail{State: StateTimeout}, VersionDetail{State: StateTLS}) {
		t.Fatal("timeouts on both requested TLS versions must classify as transport failure")
	}
	for _, details := range [][]VersionDetail{
		{{State: StateDNS}, {State: StateTimeout}},
		{{State: StateTimeout}, {State: StateHTTP}},
		{{State: StateTimeout}, {State: StateNone}},
	} {
		if allMediaVersionsHaveNetworkFailure(details...) {
			t.Fatalf("non-network condition classified as transport failure: %+v", details)
		}
	}
	r := TargetResult{Verdict: VerdictOK}
	applyMediaToResult(&r, MediaProbe{Class: MediaFail, Text: "network failure"})
	if r.Verdict != VerdictFail {
		t.Fatalf("media fail verdict = %q", r.Verdict)
	}
}

func TestWithWssizeMediaTimeoutsAndDefaults(t *testing.T) {
	def := (Options{}).withDefaults()
	if def.MediaConnectTimeout != DefaultMediaConnectTimeout || def.MediaMaxTime != DefaultMediaMaxTime || def.MediaStall != DefaultMediaStall {
		t.Fatalf("default media timeouts = %v/%v/%v, want 5s/15s/10s", def.MediaConnectTimeout, def.MediaMaxTime, def.MediaStall)
	}
	ws := WithWssizeMediaTimeouts(Options{})
	if ws.MediaConnectTimeout != WssizeMediaConnectTimeout || ws.MediaMaxTime != WssizeMediaMaxTime || ws.MediaStall != WssizeMediaStall {
		t.Fatalf("wssize media timeouts = %v/%v/%v, want 8s/45s/15s", ws.MediaConnectTimeout, ws.MediaMaxTime, ws.MediaStall)
	}
}

func TestProbeMediaSegmentAbortsOnStall(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-65535/1048576")
		w.Header().Set("Content-Type", "audio/mp4")
		w.Header().Set("Content-Length", "65536")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(make([]byte, 4096))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-unblock:
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()

	dialer := &net.Dialer{}
	opts := Options{
		InsecureSkipVerify:  true,
		MediaConnectTimeout: 2 * time.Second,
		MediaMaxTime:        5 * time.Second,
		MediaStall:          120 * time.Millisecond,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	exp := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	rawURL := "https://rr1---sn-a.googlevideo.com/videoplayback?sig=x&expire=" + exp
	got := ProbeMediaSegment(context.Background(), rawURL, opts, 0, 65536, 1048576, "audio/mp4")
	if got.State != DLCut || got.Err != ErrTimeout {
		t.Fatalf("stalled probe = %+v, want State=cut Err=timeout", got)
	}
	if got.Size != 4096 {
		t.Fatalf("read size = %d, want 4096", got.Size)
	}
}

func TestCheckGooglevideoMediaURLsExpiredStatus(t *testing.T) {
	past := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	checker := NewChecker(Options{})
	res := checker.CheckGooglevideoMediaURLs(context.Background(), "https://rr0---sn-c.googlevideo.com/", YouTubeMedia{
		VideoID:  DefaultYouTubeVideoID,
		AudioURL: "https://rr1---sn-a.googlevideo.com/videoplayback?sig=x&expire=" + past,
		VideoURL: "https://rr2---sn-b.googlevideo.com/videoplayback?sig=x&expire=" + past,
	})
	if res.Media == nil || res.Media.Class != MediaUnknown || res.Media.ResolverStatus != "expired_media_url" {
		t.Fatalf("expired URL result = %+v", res.Media)
	}
}
