package controlplane

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func (il *invocationLab) say(t *testing.T, p Principal, key, conversation, text string) Invocation {
	t.Helper()
	r, err := il.c.CreateInvocation(t.Context(), p, il.agent, key, InvocationInput{OwnerInstruction: privateInstruction(text), ConversationID: conversation})
	if err != nil {
		t.Fatal("create invocation", key, err)
	}
	return decodeInvocation(t, r)
}

func invocationIDs(items []Invocation) []string {
	ids := []string{}
	for _, v := range items {
		ids = append(ids, v.ID)
	}
	return ids
}

func TestConversationLabelIsTheRequestersMetadata(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	v := il.say(t, alice, "k1", "conv_A-1", "alice private question")
	if v.ConversationID != "conv_A-1" || v.State != "accepted" {
		t.Fatal("the admission does not echo the label", v)
	}
	// The label is part of the request: same key and label replays, another
	// label or none conflicts.
	again, err := il.c.CreateInvocation(t.Context(), alice, il.agent, "k1", InvocationInput{OwnerInstruction: privateInstruction("alice private question"), ConversationID: "conv_A-1"})
	if err != nil || !again.Replayed || decodeInvocation(t, again).ID != v.ID {
		t.Fatal("the same labelled request did not replay", err)
	}
	for _, other := range []string{"conv_B", ""} {
		_, err = il.c.CreateInvocation(t.Context(), alice, il.agent, "k1", InvocationInput{OwnerInstruction: privateInstruction("alice private question"), ConversationID: other})
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("label %q replayed another label's receipt: %v", other, err)
		}
	}
	for _, bad := range []string{"a b", "a/b", "../x", strings.Repeat("x", 65), "é", "x\n", "a.b"} {
		if _, err = il.c.CreateInvocation(t.Context(), alice, il.agent, "bad", InvocationInput{OwnerInstruction: privateInstruction("q"), ConversationID: bad}); !errors.Is(err, ErrInput) {
			t.Fatalf("label %q accepted: %v", bad, err)
		}
	}
	if v := il.say(t, alice, "long", strings.Repeat("x", 64), "q"); v.ConversationID != strings.Repeat("x", 64) {
		t.Fatal("a 64-character label", v)
	}
	plain := il.say(t, alice, "plain", "", "no label")
	if plain.ConversationID != "" {
		t.Fatal("an unlabelled invocation shows a label", plain)
	}
	raw, err := il.c.CreateInvocation(t.Context(), alice, il.agent, "plain", InvocationInput{OwnerInstruction: privateInstruction("no label")})
	if err != nil || !raw.Replayed || strings.Contains(string(raw.Body), "conversation_id") {
		t.Fatal("an unlabelled receipt names a label", string(raw.Body), err)
	}

	// The requester reads its label; a role that reads every invocation's
	// metadata does not.
	got, err := il.c.GetInvocation(t.Context(), alice, v.ID)
	if err != nil || got.ConversationID != "conv_A-1" {
		t.Fatal("the requester does not see its label", got, err)
	}
	adm, err := il.c.GetInvocation(t.Context(), il.owner, v.ID)
	meta, _ := json.Marshal(adm)
	if err != nil || adm.RequestedBy == "" || adm.ConversationID != "" || strings.Contains(string(meta), "conv_A-1") {
		t.Fatal("an administrator sees another person's label", string(meta), err)
	}
	for _, p := range []Principal{alice, il.owner} {
		body, _ := json.Marshal(mustInvocationList(t, il, p))
		if strings.Contains(string(body), "conv_A-1") != (p.ID == alice.ID) {
			t.Fatal("list labels", p.ID == alice.ID, string(body))
		}
	}
	// The label is metadata beside the private content, never inside it.
	var stored string
	if err = il.s.pool.QueryRow(t.Context(), "SELECT conversation_id FROM platform_operations WHERE id=$1", v.ID).Scan(&stored); err != nil || stored != "conv_A-1" {
		t.Fatal("stored label", stored, err)
	}
	if _, err = il.s.pool.Exec(t.Context(), "UPDATE platform_operations SET conversation_id='a b' WHERE id=$1", v.ID); err == nil {
		t.Fatal("the database accepts a malformed label")
	}
}

func TestInvocationListFiltersTheCallersConversation(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	bob := il.invoker(t, "bob")
	a1 := il.say(t, alice, "a1", "shared-label", "a1")
	il.say(t, alice, "b1", "other", "b1")
	a2 := il.say(t, alice, "a2", "shared-label", "a2")
	il.say(t, alice, "n1", "", "n1")
	a3 := il.say(t, alice, "a3", "shared-label", "a3")
	bobs := il.say(t, bob, "x1", "shared-label", "x1")

	list := func(p Principal, q InvocationQuery) []string {
		t.Helper()
		if q.Limit == 0 {
			q.Limit = 50
		}
		items, err := il.c.ListInvocationsMatching(t.Context(), p, il.agent, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range items {
			if v.ConversationID != q.ConversationID {
				t.Fatal("an item of another conversation", v)
			}
		}
		return invocationIDs(items)
	}
	same := func(got []string, want ...string) {
		t.Helper()
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	same(list(alice, InvocationQuery{ConversationID: "shared-label"}), a3.ID, a2.ID, a1.ID)
	same(list(bob, InvocationQuery{ConversationID: "shared-label"}), bobs.ID)
	// A role that reads every invocation filters only its own: none here.
	same(list(il.owner, InvocationQuery{ConversationID: "shared-label"}))
	if len(list(il.owner, InvocationQuery{})) != 6 {
		t.Fatal("the unfiltered administrative list changed")
	}
	same(list(alice, InvocationQuery{ConversationID: "shared-label", Limit: 2}), a3.ID, a2.ID)
	same(list(alice, InvocationQuery{ConversationID: "shared-label", After: a2.ID, Limit: 2}), a1.ID)
	same(list(alice, InvocationQuery{ConversationID: "missing"}))

	il.complete(t, a1.ID)
	same(list(alice, InvocationQuery{ConversationID: "shared-label", State: "completed"}), a1.ID)
	same(list(alice, InvocationQuery{ConversationID: "other", State: "completed"}))

	for _, bad := range []string{"a b", strings.Repeat("x", 65), "a/b"} {
		if _, err := il.c.ListInvocationsMatching(t.Context(), alice, il.agent, InvocationQuery{ConversationID: bad, Limit: 10}); !errors.Is(err, ErrInput) {
			t.Fatalf("filter %q accepted: %v", bad, err)
		}
	}
	// The former entry point keeps its behaviour.
	if items, err := il.c.ListInvocations(t.Context(), alice, il.agent, "", "", 50); err != nil || len(items) != 5 {
		t.Fatal("ListInvocations", len(items), err)
	}
}

func TestConversationsListTheCallersOwnByLatestActivity(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	bobMember, bob := il.person(t, "bob")
	bobRight := assign(t, il.tenantLab, il.owner, il.agent, CreateAssignmentInput{PrincipalID: bobMember.PrincipalID, Permissions: []string{"read_metadata", "invoke"}}, "assign-bob")
	_, carol := il.person(t, "carol")

	a1 := il.say(t, alice, "a1", "conv-a", "first secret question")
	b1 := il.say(t, alice, "b1", "conv-b", "b")
	a2 := il.say(t, alice, "a2", "conv-a", "a")
	n1 := il.say(t, alice, "n1", "", "no label")
	a3 := il.say(t, alice, "a3", "conv-a", "a")
	x1 := il.say(t, bob, "x1", "conv-a", "bob's own")

	conversations := func(p Principal, after string, limit int) []Conversation {
		t.Helper()
		items, err := il.c.ListConversations(t.Context(), p, il.agent, after, limit)
		if err != nil {
			t.Fatal(err)
		}
		return items
	}
	got := conversations(alice, "", 50)
	if len(got) != 2 {
		t.Fatal("alice's conversations", got)
	}
	want := Conversation{ConversationID: "conv-a", AgentID: il.agent, InvocationCount: 3, FirstInvocationID: a1.ID, LastInvocationID: a3.ID, LastState: "accepted"}
	first := got[0]
	first.FirstInvocationAt, first.LastInvocationAt, first.Cursor = want.FirstInvocationAt, want.LastInvocationAt, want.Cursor
	if first != want || got[0].FirstInvocationAt.IsZero() || got[0].LastInvocationAt.Before(got[0].FirstInvocationAt) {
		t.Fatalf("conv-a: got %+v, want %+v", got[0], want)
	}
	if got[1].ConversationID != "conv-b" || got[1].InvocationCount != 1 || got[1].FirstInvocationID != b1.ID || got[1].LastInvocationID != b1.ID {
		t.Fatalf("conv-b: %+v", got[1])
	}
	body, _ := json.Marshal(got)
	if strings.Contains(string(body), "secret") {
		t.Fatal("a conversation shows content")
	}

	// New activity moves a conversation first; its latest state follows.
	// The agent answers in its queue's order.
	for _, v := range []Invocation{a1, b1, a2, n1, a3, x1} {
		il.complete(t, v.ID)
	}
	b2 := il.say(t, alice, "b2", "conv-b", "b")
	if got = conversations(alice, "", 50); got[0].ConversationID != "conv-b" || got[0].LastState != "accepted" || got[1].LastState != "completed" {
		t.Fatalf("states before the answer: %+v", got)
	}
	il.complete(t, b2.ID)
	got = conversations(alice, "", 50)
	if len(got) != 2 || got[0].ConversationID != "conv-b" || got[0].InvocationCount != 2 || got[0].LastInvocationID != b2.ID || got[0].LastState != "completed" {
		t.Fatalf("after new activity: %+v", got)
	}
	page := conversations(alice, "", 1)
	next := conversations(alice, page[0].ConversationID, 1)
	end := conversations(alice, next[0].ConversationID, 1)
	if len(page) != 1 || page[0].ConversationID != "conv-b" || len(next) != 1 || next[0].ConversationID != "conv-a" || len(end) != 0 {
		t.Fatal("pagination", page, next, end)
	}
	if len(conversations(alice, "unknown", 10)) != 0 {
		t.Fatal("an unknown cursor continued the list")
	}

	// Each person sees only their own; a role that reads every invocation
	// sees none of them.
	if got = conversations(bob, "", 50); len(got) != 1 || got[0].InvocationCount != 1 || got[0].LastInvocationID != x1.ID {
		t.Fatal("bob's conversations", got)
	}
	if got = conversations(il.owner, "", 50); len(got) != 0 {
		t.Fatal("an administrator listed other people's conversations", got)
	}
	if _, err := il.c.ListConversations(t.Context(), carol, il.agent, "", 50); !errors.Is(err, ErrNotFound) {
		t.Fatal("a member without assignment listed conversations", err)
	}
	if _, err := il.a.RevokeAgentAssignment(t.Context(), il.owner, il.agent, bobRight.ID, "revoke-bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := il.c.ListConversations(t.Context(), bob, il.agent, "", 50); !errors.Is(err, ErrNotFound) {
		t.Fatal("a former assignee listed conversations", err)
	}
	if _, err := il.c.ListConversations(t.Context(), alice, "agt_missing", "", 50); !errors.Is(err, ErrNotFound) {
		t.Fatal("an unknown agent", err)
	}
	for _, limit := range []int{0, 201} {
		if _, err := il.c.ListConversations(t.Context(), alice, il.agent, "", limit); !errors.Is(err, ErrInput) {
			t.Fatal("limit", limit, err)
		}
	}
	if _, err := il.c.ListConversations(t.Context(), alice, il.agent, "a b", 10); !errors.Is(err, ErrInput) {
		t.Fatal("a malformed cursor", err)
	}
}
