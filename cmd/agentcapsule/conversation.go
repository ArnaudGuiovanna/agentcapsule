package main

import (
	"encoding/json"
	"errors"
	"regexp"
)

// conversationLabel is the form of an invocation's conversation_id.
var conversationLabel = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// conversationInvocation labels an invocation body with a conversation. A
// leading Pi control part names the same conversation, so that the label
// that lists it and the session Pi resumes cannot differ. A Pi status query
// names the conversation in its control only: it is not a message.
func conversationInvocation(raw []byte, conversation string, status bool) ([]byte, error) {
	if !conversationLabel.MatchString(conversation) {
		return nil, errors.New("--conversation takes 1 to 64 ASCII letters, digits, _ and -")
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(raw, &body); err != nil || body == nil {
		return nil, errors.New("invalid invocation body")
	}
	var content []json.RawMessage
	if body["content"] != nil {
		if err := json.Unmarshal(body["content"], &content); err != nil {
			return nil, errors.New("invalid invocation content")
		}
	}
	var first struct {
		Type string                    `json:"type"`
		JSON map[string]map[string]any `json:"json"`
	}
	pi := len(content) > 0 && json.Unmarshal(content[0], &first) == nil && first.Type == "json" && len(first.JSON) == 1 && first.JSON["agentcapsule_pi"] != nil
	if status && !pi {
		return nil, errors.New("--conversation needs a Pi status query")
	}
	var err error
	if pi {
		first.JSON["agentcapsule_pi"]["conversation"] = conversation
		if content[0], err = json.Marshal(map[string]any{"type": "json", "json": first.JSON}); err != nil {
			return nil, err
		}
		if body["content"], err = json.Marshal(content); err != nil {
			return nil, err
		}
	}
	if !status {
		if body["conversation_id"], err = json.Marshal(conversation); err != nil {
			return nil, err
		}
	}
	return json.Marshal(body)
}
