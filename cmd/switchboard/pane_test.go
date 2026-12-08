package main

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestGoToPane(t *testing.T) {
	var calls [][]string
	fail := map[string]error{}
	previous := tmux
	tmux = func(_ context.Context, args ...string) error {
		calls = append(calls, args)
		return fail[args[0]]
	}
	t.Cleanup(func() { tmux = previous })
	both := [][]string{{"select-pane", "-t", "%12"}, {"switch-client", "-t", "%12"}}

	if err := goToPane(context.Background(), "%12"); err != nil || !reflect.DeepEqual(calls, both) {
		t.Fatalf("tmux was asked %q, %v", calls, err)
	}
	// Nobody is attached: the pane is selected all the same.
	calls, fail["switch-client"] = nil, errors.New("no current client")
	if err := goToPane(context.Background(), "%12"); err != nil || !reflect.DeepEqual(calls, both) {
		t.Fatalf("without a client tmux was asked %q, %v", calls, err)
	}
	// A pane that is gone is said, and no client is moved.
	calls, fail["select-pane"] = nil, errors.New("can't find pane: %12")
	if err := goToPane(context.Background(), "%12"); err == nil || err.Error() != "can't find pane: %12" || len(calls) != 1 {
		t.Fatalf("for a pane that is gone tmux was asked %q, %v", calls, err)
	}
	// Only the id of a pane reaches tmux.
	calls, fail = nil, map[string]error{}
	for _, pane := range []string{"", "12", "%", "%1 ", " %1", "%1;kill-server", "=shop-login", "%1\n%2", "-t"} {
		if err := goToPane(context.Background(), pane); err == nil || !strings.Contains(err.Error(), "does not name a pane") || len(calls) != 0 {
			t.Fatalf("%q: tmux was asked %q, %v", pane, calls, err)
		}
	}
}
