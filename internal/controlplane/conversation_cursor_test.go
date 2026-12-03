package controlplane

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// Review R2 #8: the next page of the conversation list starts after a
// position, not after a label: a conversation that got new activity
// between two pages does not bring back the ones already listed.
func TestConversationPagesDoNotRepeatAfterNewActivity(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	il.say(t, alice, "a1", "conv-a", "a")
	il.say(t, alice, "b1", "conv-b", "b")
	il.say(t, alice, "c1", "conv-c", "c")
	list := func(after string, limit int) []string {
		t.Helper()
		items, err := il.c.ListConversations(t.Context(), alice, il.agent, after, limit)
		if err != nil {
			t.Fatal(err)
		}
		var labels []string
		for _, v := range items {
			labels = append(labels, v.ConversationID)
		}
		return labels
	}
	// What a client sends for the next page: the last item's cursor, or
	// its label where the answer has none.
	next := func(limit int) string {
		t.Helper()
		items, err := il.c.ListConversations(t.Context(), alice, il.agent, "", limit)
		if err != nil || len(items) != limit {
			t.Fatal(items, err)
		}
		var item map[string]any
		b, _ := json.Marshal(items[limit-1])
		_ = json.Unmarshal(b, &item)
		if cursor, ok := item["cursor"].(string); ok && cursor != "" {
			return cursor
		}
		return items[limit-1].ConversationID
	}
	if got := list("", 2); !slices.Equal(got, []string{"conv-c", "conv-b"}) {
		t.Fatal("first page", got)
	}
	cursor := next(2)
	il.say(t, alice, "b2", "conv-b", "b again")
	if got := list(cursor, 2); !slices.Equal(got, []string{"conv-a"}) {
		t.Fatal("the page after conv-b, which got new activity", got)
	}
	// A cursor names a position, so it outlives its conversation's purge.
	if got := list(cursor, 2); !slices.Equal(got, []string{"conv-a"}) {
		t.Fatal("the same cursor again", got)
	}
	// The label form is still accepted: after that conversation's current
	// last activity.
	if got := list("conv-c", 10); !slices.Equal(got, []string{"conv-a"}) {
		t.Fatal("after a label", got)
	}
	if got := list("unknown", 10); len(got) != 0 {
		t.Fatal("after an unknown label", got)
	}
	for _, bad := range []string{"c.", "c.!!", "c.bm90LWEtY3Vyc29y", "c.MTIzNDU2", "c.YWJjOmNvbnYtYQ"} {
		if _, err := il.c.ListConversations(t.Context(), alice, il.agent, bad, 10); !errors.Is(err, ErrInput) {
			t.Fatalf("cursor %q accepted: %v", bad, err)
		}
	}
}
