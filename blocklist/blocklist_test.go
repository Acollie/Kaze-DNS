package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func Test_BlockList(t *testing.T) {
	t.Run("add item", func(t *testing.T) {
		b := New()
		require.False(t, b.Blocked("example.com"))
		require.NoError(t, b.Add("example.com"))
		require.True(t, b.Blocked("example.com"))
		require.False(t, b.Blocked("www.example.com"))
		require.ErrorIs(t, b.Add("example.com"), ErrAlreadyExists)
	})
	t.Run("match ignores trailing dot and case", func(t *testing.T) {
		b := New()
		require.NoError(t, b.Add("Ads.Example.com"))
		require.True(t, b.Blocked("ads.EXAMPLE.com."))
		require.NoError(t, b.Remove("ads.example.com."))
		require.False(t, b.Blocked("ads.example.com"))
	})
	t.Run("add takes the host of a URL", func(t *testing.T) {
		b := New()
		require.NoError(t, b.Add("https://ads.example.com:8443/x?y"))
		require.Equal(t, []string{"ads.example.com"}, b.Get())
	})
	t.Run("add rejects what is not a domain", func(t *testing.T) {
		b := New()
		for _, input := range []string{"", ".", "*.", "a b.com", "a..com", "1.2.3.4", "http://", "a.*.com", "ex\nample.com"} {
			require.ErrorIs(t, b.Add(input), ErrInvalid, input)
		}
	})
	t.Run("wildcard covers the name and its subdomains", func(t *testing.T) {
		b := New()
		require.NoError(t, b.Add("*.example.com"))
		require.True(t, b.Blocked("example.com."))
		require.True(t, b.Blocked("a.b.example.com."))
		require.False(t, b.Blocked("notexample.com."))
		require.False(t, b.Blocked("com."))
		require.False(t, b.Blocked("."))
	})
	t.Run("allow wins", func(t *testing.T) {
		b := New()
		require.NoError(t, b.Add("*.example.com"))
		require.NoError(t, b.Allow("example.com"))
		require.False(t, b.Blocked("example.com"))
		require.True(t, b.Blocked("www.example.com"))
		require.Equal(t, []string{"*.example.com"}, b.Get())

		require.NoError(t, b.Allow("*.example.com"))
		require.False(t, b.Blocked("www.example.com"))
		require.Empty(t, b.Get())
		require.ErrorIs(t, b.Add("www.example.com"), ErrAllowed)
	})
	t.Run("an allowed exact name does not stop a wildcard from being added", func(t *testing.T) {
		b := New()
		require.NoError(t, b.Allow("example.com"))
		require.NoError(t, b.Add("*.example.com"))
		require.True(t, b.Blocked("www.example.com"))
		require.False(t, b.Blocked("example.com"))
	})
	t.Run("remove missing item", func(t *testing.T) {
		require.ErrorIs(t, New().Remove("example.com"), ErrDoesNotExist)
		require.ErrorIs(t, New().Remove("*.example.com"), ErrDoesNotExist)
	})
	t.Run("removing a wildcard leaves no allowlist entry behind", func(t *testing.T) {
		b := New()
		require.NoError(t, b.Add("*.example.com"))
		require.NoError(t, b.Remove("*.example.com"))
		require.NoError(t, b.Add("www.example.com"))
	})
	t.Run("a removed name stays unblocked after a reload", func(t *testing.T) {
		b := New()
		b.setSource("list", parseBlockList("ads.example.com\n||track.example.com^\n"))
		for _, name := range []string{"ads.example.com", "*.track.example.com"} {
			require.NoError(t, b.Remove(name))
			require.ErrorIs(t, b.Remove(name), ErrDoesNotExist)
		}
		b.setSource("list", parseBlockList("ads.example.com\n||track.example.com^\n"))
		require.False(t, b.Blocked("ads.example.com"))
		require.False(t, b.Blocked("x.track.example.com"))

		require.NoError(t, b.Add("ads.example.com"))
		require.True(t, b.Blocked("ads.example.com"))
	})
}

func Test_parseBlockList(t *testing.T) {
	list := parseBlockList(`# comment
127.0.0.1 localhost
127.0.0.1 localhost.localdomain
::1 ip6-localhost
0.0.0.0 0.0.0.0
0.0.0.0 one.example two.example # trailing comment
0.0.0.0 one.example
192.168.1.2 nas.example
Three.Example
*.four.example
||five.example^
||six.example^$third-party
@@||seven.example^
! adblock comment
<p>404 page.example</p>
`)
	b := New()
	b.setSource("list", list)
	require.Equal(t, []string{"*.five.example", "*.four.example", "one.example", "three.example", "two.example"}, b.Get())
}

func Test_Load(t *testing.T) {
	status, body := http.StatusOK, "0.0.0.0 old.example\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	b := New()
	n, err := b.Load(t.Context(), srv.URL)
	require.NoError(t, err)
	require.Equal(t, 1, n)

	// Neither an error page nor an empty list replaces a good list.
	status, body = http.StatusNotFound, "0.0.0.0 error.example\n"
	_, err = b.Load(t.Context(), srv.URL)
	require.Error(t, err)
	status, body = http.StatusOK, "<html></html>"
	_, err = b.Load(t.Context(), srv.URL)
	require.Error(t, err)
	require.Equal(t, []string{"old.example"}, b.Get())
}

func Test_Refresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list")
	write := func(content string) {
		// Rename, so that a reload never sees a half-written file.
		require.NoError(t, os.WriteFile(path+".new", []byte(content), 0o600))
		require.NoError(t, os.Rename(path+".new", path))
	}
	write("old.example")
	b := New()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { b.Refresh(ctx, path, 5*time.Millisecond); close(done) }()
	require.Eventually(t, func() bool { return b.Blocked("old.example") }, 5*time.Second, time.Millisecond)
	write("new.example")
	require.Eventually(t, func() bool { return b.Blocked("new.example") && !b.Blocked("old.example") }, 5*time.Second, time.Millisecond)
	cancel()
	<-done
}

func Test_ConcurrentUse(t *testing.T) {
	b := New()
	require.NoError(t, b.UseState(filepath.Join(t.TempDir(), "state.json")))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 30 {
				_ = b.Add("a.example")
				b.Blocked("a.example")
				b.setSource("list", parseBlockList("b.example"))
				b.Get()
				_, _ = b.Pause(time.Nanosecond)
				b.PausedUntil()
				_ = b.Remove("b.example")
				_ = b.Remove("a.example")
			}
		})
	}
	wg.Wait()
}

func Test_BlockedFor(t *testing.T) {
	b := New()
	require.NoError(t, b.Add("*.tracker.example"))
	name, blocked := b.BlockedFor(netip.Addr{}, "www.shop.example.", "CDN.tracker.example.")
	require.True(t, blocked)
	require.Equal(t, "cdn.tracker.example", name)
	_, blocked = b.BlockedFor(netip.Addr{}, "www.shop.example.", "cdn.shop.example.")
	require.False(t, blocked)

	// Allowing either the site or the target is enough.
	require.NoError(t, b.Allow("www.shop.example"))
	_, blocked = b.BlockedFor(netip.Addr{}, "www.shop.example.", "cdn.tracker.example.")
	require.False(t, blocked)
	require.NoError(t, b.Allow("cdn.tracker.example"))
	_, blocked = b.BlockedFor(netip.Addr{}, "other.example.", "cdn.tracker.example.")
	require.False(t, blocked)
}

func Test_Pause(t *testing.T) {
	now := time.Now()
	b := New()
	b.now = func() time.Time { return now }
	require.NoError(t, b.Add("ads.example"))
	b.setSource("list", parseBlockList("list.example.com"))

	for _, d := range []time.Duration{0, -time.Minute, MaxPause + 1} {
		_, err := b.Pause(d)
		require.ErrorIs(t, err, ErrPauseLength)
	}
	require.True(t, b.Blocked("ads.example"))

	until, err := b.Pause(5 * time.Minute)
	require.NoError(t, err)
	require.Equal(t, until, b.PausedUntil())
	require.False(t, b.Blocked("ads.example"))

	// Changes made during a pause still apply afterwards.
	require.NoError(t, b.Remove("list.example.com"))
	require.NoError(t, b.Add("more.example"))

	now = now.Add(5 * time.Minute)
	require.Zero(t, b.PausedUntil())
	require.True(t, b.Blocked("ads.example"))
	require.True(t, b.Blocked("more.example"))
	require.False(t, b.Blocked("list.example.com"))

	_, err = b.Pause(time.Hour)
	require.NoError(t, err)
	b.Resume()
	require.True(t, b.Blocked("ads.example"))
}

func Test_State(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	list := parseBlockList("listed.example.com\n*.wild.example.com")
	// start imitates a start of the server with one configured block and allow.
	start := func(t *testing.T) *BlocksCli {
		b := New()
		require.NoError(t, b.Add("configured.example"))
		require.NoError(t, b.Allow("allowed.example"))
		require.NoError(t, b.UseState(path))
		b.setSource("list", list)
		return b
	}

	b := start(t)
	require.NoError(t, b.Add("added.example"))
	require.NoError(t, b.Add("*.added.example.com"))
	require.NoError(t, b.Add("temporary.example"))
	require.NoError(t, b.Remove("temporary.example"))
	require.NoError(t, b.Remove("listed.example.com"))
	require.NoError(t, b.Allow("ok.wild.example.com"))
	require.NoError(t, b.Remove("configured.example"))
	require.NoError(t, b.Add("allowed.example"))
	require.ErrorIs(t, b.Add("added.example"), ErrAlreadyExists)
	want := b.Get()
	require.Equal(t, []string{"*.added.example.com", "*.wild.example.com", "added.example", "allowed.example"}, want)

	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.JSONEq(t, `{"block": ["*.added.example.com", "added.example", "allowed.example"],
		"allow": ["listed.example.com", "ok.wild.example.com"], "remove": ["configured.example"]}`, string(content))

	for range 2 { // the second start reads what the first one wrote
		b = start(t)
		require.Equal(t, want, b.Get())
		require.False(t, b.Blocked("ok.wild.example.com"))
	}
	files, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	require.Len(t, files, 1, "no temporary files are left")

	// An entry can be configured again after leaving the configuration once.
	b = New()
	require.NoError(t, b.UseState(path))
	b = start(t)
	require.True(t, b.Blocked("configured.example"))
}

func Test_StateFailures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	for _, content := range []string{"{", `{"blocked": []}`, `{"block": ["not a domain"]}`} {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		require.Error(t, New().UseState(path), content)
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, content, string(got), "a damaged file is left for the user to look at")
	}
	require.Error(t, New().UseState(filepath.Join(dir, "missing", "state.json")))

	// A change that cannot be saved is undone.
	sub := filepath.Join(dir, "sub")
	require.NoError(t, os.Mkdir(sub, 0o700))
	b := New()
	require.NoError(t, b.UseState(filepath.Join(sub, "state.json")))
	require.NoError(t, b.Add("kept.example"))
	require.NoError(t, os.RemoveAll(sub))
	require.ErrorIs(t, b.Add("a.example"), ErrNotSaved)
	require.ErrorIs(t, b.Remove("kept.example"), ErrNotSaved)
	require.ErrorIs(t, b.Allow("kept.example"), ErrNotSaved)
	require.Equal(t, []string{"kept.example"}, b.Get())
	require.Equal(t, map[string]decision{"kept.example": decidedBlock}, b.decisions)
}

func Test_Groups(t *testing.T) {
	b := New()
	extra, err := b.UseGroups(strings.NewReader(`{
		"kids": {
			"clients": ["192.168.1.0/24", "fd00::/64"],
			"block": ["*.video.example", "both.example"],
			"allow": ["school.example"],
			"blocklists": ["strict", "everyone"]
		},
		"tv": {"clients": ["192.168.1.7"], "shared": false, "block": ["tv-ads.example"]}
	}`), []string{"everyone"})
	require.NoError(t, err)
	require.Equal(t, []string{"strict"}, extra)
	b.setSource("everyone", parseBlockList("ads.example.com\nschool.example\n"))
	b.setSource("strict", parseBlockList("games.example\n"))
	require.NoError(t, b.Allow("both.example"))
	require.NoError(t, b.Allow("games.example"))
	require.Equal(t, []string{"ads.example.com", "school.example"}, b.Get(), "lists of groups are not shared")

	const adult, kid, kid6, tv = "192.168.2.1", "192.168.1.50", "fd00::5", "192.168.1.7"
	tests := []struct {
		client, name string
		want         bool
	}{
		{adult, "ads.example.com", true},
		{adult, "www.video.example", false},
		{adult, "games.example", false},
		{adult, "school.example", true},
		{kid, "ads.example.com", true},
		{kid, "www.video.example", true},
		{kid6, "www.video.example", true},
		{kid, "games.example", true},     // a group's list beats the shared allowlist
		{kid, "both.example", true},      // and so does its own block
		{kid, "school.example", false},   // a group's allow beats the shared lists
		{tv, "www.video.example", false}, // the most specific range wins
		{tv, "ads.example.com", false},
		{tv, "tv-ads.example", true},
	}
	check := func(t *testing.T, client, name string) bool {
		_, blocked := b.BlockedFor(netip.MustParseAddr(client), name)
		return blocked
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, check(t, tt.client, tt.name), "%s asks for %s", tt.client, tt.name)
	}
	require.ErrorIs(t, b.Remove("strict.example"), ErrDoesNotExist)

	// A pause lifts the shared rules only.
	_, err = b.Pause(time.Minute)
	require.NoError(t, err)
	require.False(t, check(t, adult, "ads.example.com"))
	require.True(t, check(t, kid, "www.video.example"))
	require.True(t, check(t, kid, "ads.example.com"), "the group names this list itself")
	require.False(t, check(t, tv, "ads.example.com"))
}

func Test_GroupErrors(t *testing.T) {
	for _, config := range []string{
		`{`,
		`{} {}`,
		`{"a": {"clients": ["10.0.0.1"], "blocked": []}}`,
		`{"a": {"block": ["x.example"]}}`,
		`{"a": {"clients": ["10.0.0"]}}`,
		`{"a": {"clients": ["10.0.0.1"], "block": ["not a domain"]}}`,
		`{"a": {"clients": ["10.0.0.1"]}, "b": {"clients": ["10.0.0.1/32"]}}`,
	} {
		_, err := New().UseGroups(strings.NewReader(config), nil)
		require.Error(t, err, config)
	}
}
