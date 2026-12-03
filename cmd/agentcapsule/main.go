// Command agentcapsule administers AgentCapsule over HTTPS.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/hostops"
)

type terminalFailure struct{ state string }

func (e terminalFailure) Error() string { return "operation ended with " + e.state }

type usageError struct{ error }
type console struct {
	in          io.Reader
	out, errout io.Writer
	contextName string
	outputFile  string
}

func (cli console) print(v any, id string) error {
	envelope := struct {
		Version    int       `json:"version"`
		Context    string    `json:"context,omitempty"`
		ObservedAt time.Time `json:"observed_at"`
		RequestID  string    `json:"request_id,omitempty"`
		Data       any       `json:"data"`
	}{1, cli.contextName, time.Now().UTC(), id, v}
	if cli.outputFile != "" {
		b, err := json.Marshal(envelope)
		if err != nil {
			return err
		}
		// Only create new outputs. Existing configuration, credentials and
		// support archives must survive a mistaken destination or failed write.
		f, err := createPrivateFile(cli.outputFile)
		if err != nil {
			return err
		}
		if _, err = f.Write(append(b, '\n')); err == nil {
			err = f.Sync()
		}
		cerr := f.Close()
		if err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(cli.outputFile)
		}
		return err
	}
	return json.NewEncoder(cli.out).Encode(envelope)
}

// finishCredentialOutput removes only the file this command reserved. The
// destination can be renamed or replaced while a network request is in flight.
func finishCredentialOutput(f *os.File, result error) error {
	return finishOwnedOutput(f, result, "credential")
}

// finishOwnedOutput syncs and closes f, and on failure removes its path only
// while the path still names f. A path renamed or replaced meanwhile is an
// error, and is left alone.
func finishOwnedOutput(f *os.File, result error, what string) error {
	path := f.Name()
	opened, statErr := f.Stat()
	current, pathErr := os.Lstat(path)
	same := statErr == nil && pathErr == nil && os.SameFile(opened, current)
	if !same {
		result = errors.Join(result, fmt.Errorf("%s destination changed: %s", what, path), statErr, pathErr)
	}
	if result == nil {
		result = f.Sync()
	}
	result = errors.Join(result, f.Close())
	if result != nil && same {
		result = errors.Join(result, os.Remove(path))
	}
	return result
}

func randomKey() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func run(ctx context.Context, args []string, in io.Reader, out, errout io.Writer) (result error) {
	cli := console{in: in, out: out, errout: errout}
	if len(args) == 1 && args[0] == "--version" {
		args = []string{"version"}
	}
	if handled, err := runHostCommand(ctx, args, in, out, errout); handled {
		return err
	}
	args, fingerprints, err := takeKeyFingerprints(args)
	if err != nil {
		return usageError{err}
	}
	pos, o, err := parse(args)
	if err != nil {
		return usageError{err}
	}
	register := len(pos) >= 2 && pos[0] == "app" && pos[1] == "register"
	if len(fingerprints) > 0 && !register {
		return usageError{errors.New("--key-fingerprint applies to app register")}
	}
	help := o.take("help") != ""
	if len(pos) > 0 && pos[0] == "pi" && (len(pos) == 1 || help) || len(pos) > 1 && pos[0] == "help" && pos[1] == "pi" {
		_, err = io.WriteString(out, piHelp)
		return err
	}
	if len(pos) == 0 || help || pos[0] == "help" {
		listCommands(out)
		return nil
	}
	o.take("json")
	nonInteractive := o.take("non-interactive") != ""
	cli.contextName = o.take("context")
	cli.outputFile = o.take("output-file")
	if len(pos) == 1 && pos[0] == "version" {
		if err = o.done(); err != nil {
			return usageError{err}
		}
		return cli.print(map[string]any{"release": hostops.Version, "api_major": 1, "cli_protocol": 1}, "")
	}
	if pos[0] == "identity" {
		return cli.identity(pos, o)
	}
	if len(pos) >= 2 && pos[0] == "corpus" && (pos[1] == "init" || pos[1] == "lint") {
		return cli.corpus(pos, o)
	}
	dir, err := configDir()
	if err != nil {
		return err
	}
	if pos[0] == "context" {
		return cli.contextCommand(dir, pos[1:], o)
	}
	name, err := currentName(dir, cli.contextName)
	if err != nil {
		return err
	}
	cli.contextName = name
	if len(pos) >= 2 && pos[0] == "pi" && pos[1] == "profile" {
		return cli.piProfileCommand(dir, name, pos[2:], o)
	}
	identityCommand := pos[0] == "login" || pos[0] == "logout" || strings.Join(pos, " ") == "session renew"
	if identityCommand {
		unlock, err := lockConfig(filepath.Join(dir, "lock-"+name))
		if err != nil {
			return fmt.Errorf("context busy: %w", err)
		}
		defer unlock()
	}
	c, err := loadContext(dir, name)
	if err != nil {
		return err
	}
	api, err := newClient(c)
	if err != nil {
		return err
	}
	defer api.http.CloseIdleConnections()
	cmd := strings.Join(pos, " ")
	if cmd == "pi import" {
		return cli.piImport(ctx, api, o)
	}
	if cmd == "doctor" || cmd == "support export" || cmd == "status" {
		watch := o.take("watch") != ""
		if watch && (cmd != "status" || cli.outputFile != "") {
			return errors.New("--watch requires status on stdout")
		}
		if err = o.done(); err != nil {
			return usageError{err}
		}
		return cli.status(ctx, api, cmd, watch)
	}
	if identityCommand {
		if err = api.compatible(ctx); err != nil {
			return err
		}
		return cli.sessionCommand(ctx, dir, name, api, strings.Join(pos, " "), o)
	}
	piStatus := len(pos) >= 2 && pos[0] == "pi" && pos[1] == "status"
	if piStatus {
		pos[0], pos[1] = "agent", "invoke"
	}
	var piAlias, conversation string
	if !piStatus && len(pos) >= 2 && pos[0] == "agent" && pos[1] == "invoke" {
		piAlias = o.take("pi-profile")
	}
	if len(pos) >= 2 && pos[0] == "agent" && pos[1] == "invoke" {
		conversation = o.take("conversation")
	}
	watch := len(pos) >= 2 && (pos[0] == "invocation" && pos[1] == "watch" || pos[0] == "agent" && pos[1] == "invoke" && o.take("watch") != "")
	textOnly := false
	if watch || piStatus {
		textOnly = o.take("text") != ""
		if cli.outputFile != "" && (!piStatus || textOnly) {
			return usageError{errors.New("invocation watch writes to stdout")}
		}
	}
	key := o.take("idempotency-key")
	var issuerCA string
	if len(pos) >= 2 && pos[0] == "app" && (pos[1] == "verify" || register) {
		issuerCA = o.take("issuer-ca")
	}
	// Confirm an issuer's keys on a terminal unless the registration reads stdin.
	var prompt io.Reader
	if register && !nonInteractive && o["config"] != "-" && o["file"] != "-" && interactiveTerminal(in, errout) {
		prompt = in
	}
	if len(pos) >= 2 && pos[0] == "pi" && pos[1] == "template" {
		body, templateErr := piTemplate(pos[2:], o)
		if templateErr != nil {
			return usageError{templateErr}
		}
		pos = []string{"template", "publish"}
		o["file"] = "-"
		in = strings.NewReader(string(body))
	}
	a, err := buildAction(pos, o, in)
	if err != nil {
		return usageError{err}
	}
	if a.name == "invocation download" && cli.outputFile == "" {
		return usageError{errors.New("invocation download saves the file to --output-file PATH")}
	}
	if piStatus || piAlias != "" {
		a.body, err = piInvocation(a.body, c, piAlias, piStatus)
		if err != nil {
			return usageError{err}
		}
	}
	if conversation != "" {
		if a.body, err = conversationInvocation(a.body, conversation, piStatus); err != nil {
			return usageError{err}
		}
	}
	if returnsCredential(a) {
		if cli.outputFile == "" {
			return usageError{errors.New("this command issues a credential; choose a private --output-file PATH")}
		}
		f, err := createPrivateFile(cli.outputFile)
		if err != nil {
			return err
		}
		// Hold the exclusive, private file through the mutation. A successful
		// issuer response is written into this same handle by cli.print.
		cli.outputFile, cli.out = "", f
		defer func() { result = finishCredentialOutput(f, result) }()
	}
	if err = api.compatible(ctx); err != nil {
		return err
	}
	if c.SigningKey != "" {
		c.Token, err = signPersonal(c.SigningKey, c.Organization)
		if err != nil {
			return err
		}
		api.connection.Token = c.Token
	}
	if _, err = api.verifyToken(ctx, c.Token); err != nil {
		return err
	}
	if a.name == "app register" {
		if err = cli.resolveRegistrationKeys(ctx, &a, issuerCA, fingerprints, prompt); err != nil {
			return err
		}
	}
	if err = api.resolveCorpusAction(ctx, &a, c.Token); err != nil {
		return err
	}
	if a.name == "corpus-build watch" && cli.outputFile != "" {
		return usageError{errors.New("corpus-build watch writes to stdout")}
	}
	if a.name == "invocation watch" || a.name == "corpus-build watch" {
		return cli.watchInvocation(ctx, api, a.path, textOnly)
	}
	if a.name == "invocation download" {
		token := func() (string, error) {
			if c.SigningKey == "" {
				return c.Token, nil
			}
			return signPersonal(c.SigningKey, c.Organization)
		}
		return cli.downloadProducedFile(ctx, api, token, a, cli.outputFile)
	}
	if a.method != "GET" {
		for _, r := range key {
			if r < 33 || r > 126 {
				return usageError{errors.New("idempotency key must be printable ASCII without spaces")}
			}
		}
		if len(key) > 200 {
			return usageError{errors.New("idempotency key is too long")}
		}
		if key == "" {
			key = randomKey()
		}
		fmt.Fprintf(errout, "context=%s target=%s method=%s path=%s idempotency_key=%s\n", name, c.URL, a.method, strings.Split(a.path, "?")[0], key)
	}
	for {
		if c.SigningKey != "" {
			c.Token, err = signPersonal(c.SigningKey, c.Organization)
			if err != nil {
				return err
			}
		}
		var r reply
		if a.name == "corpus-build index" {
			r, err = api.requestAccept(ctx, a.method, a.path, key, c.Token, a.body, "text/markdown")
		} else {
			r, err = api.request(ctx, a.method, a.path, key, c.Token, a.body)
		}
		if err != nil {
			return err
		}
		if a.name == "corpus-build index" || a.name == "corpus-build files" {
			return cli.corpusReview(a, r)
		}
		if a.name == "app connection" || a.name == "app verify" {
			return cli.applicationCommand(ctx, a, c, r, issuerCA)
		}
		if watch || piStatus {
			var invocation struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(r.Data, &invocation) != nil || !codePattern.MatchString(invocation.ID) {
				return errors.New("invalid invocation identifier")
			}
			if piStatus {
				return cli.piStatusResult(ctx, api, invocation.ID, textOnly)
			}
			return cli.watchInvocation(ctx, api, "/v1/invocations/"+invocation.ID+"/events", textOnly)
		}
		if a.name != "operation wait" {
			return cli.print(r.Data, r.RequestID)
		}
		state, disposition, err := operationState(r.Data)
		if err != nil {
			return err
		}
		if disposition != "pending" {
			if err := cli.print(r.Data, r.RequestID); err != nil {
				return err
			}
			if disposition == "failure" {
				return terminalFailure{state}
			}
			return nil
		}
		delay, _ := strconv.Atoi(r.RetryAfter)
		if delay < 1 {
			delay = 1
		}
		if err = wait(ctx, time.Duration(min(delay, 60))*time.Second); err != nil {
			return err
		}
	}
}
func operationState(data json.RawMessage) (string, string, error) {
	var op struct {
		Status    string `json:"status"`
		State     string `json:"state"`
		Stage     string `json:"stage"`
		ErrorCode string `json:"error_code"`
	}
	if err := json.Unmarshal(data, &op); err != nil {
		return "", "", errors.New("invalid operation response")
	}
	state := op.Status
	if state == "" {
		state = op.State
	}
	if state == "" {
		state = op.Stage
	}
	switch strings.ToLower(state) {
	case "review", "published", "ready", "succeeded", "completed", "confirmed":
		return state, "success", nil
	case "lost":
		// A restore queues a rerun under the same ID unless it records a skip reason.
		if op.ErrorCode == "" {
			return state, "pending", nil
		}
		return state, "failure", nil
	case "failed", "cancelled", "canceled", "expired", "rejected", "paused", "disabled", "refused":
		return state, "failure", nil
	case "fetching", "scanning", "fetching_lfs", "converting", "packaging", "pending", "running", "accepted", "queued", "in_progress", "planned", "provisioning", "starting", "verifying", "importing", "working", "scheduled", "capturing", "restoring", "preparing", "waiting_capacity":
		return state, "pending", nil
	default:
		return "", "", fmt.Errorf("unrecognized operation state %q", state)
	}
}

func wait(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
func (cli console) contextCommand(dir string, pos []string, o options) error {
	if len(pos) == 1 && pos[0] == "list" {
		if err := o.done(); err != nil {
			return usageError{err}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		names := []string{}
		for _, e := range entries {
			n := e.Name()
			if strings.HasPrefix(n, "context-") && strings.HasSuffix(n, ".json") {
				names = append(names, n[8:len(n)-5])
			}
		}
		active, _ := currentName(dir, "")
		return cli.print(map[string]any{"items": names, "current": active}, "")
	}
	if len(pos) != 2 || !validName(pos[1]) {
		return errors.New("context expects add/use/show and a valid name")
	}
	name := pos[1]
	cli.contextName = name
	switch pos[0] {
	case "add":
		c := connection{URL: strings.TrimRight(o.take("url"), "/"), Kind: o.take("kind"), Organization: o.take("organization"), CA: o.take("ca")}
		if err := o.done(); err != nil {
			return usageError{err}
		}
		if err := c.validate(); err != nil {
			return err
		}
		if c.CA != "" {
			abs, err := filepath.Abs(c.CA)
			if err != nil {
				return err
			}
			c.CA = abs
		}
		unlock, err := lockConfig(filepath.Join(dir, "lock-"+name))
		if err != nil {
			return err
		}
		defer unlock()
		_, err = os.Lstat(contextPath(dir, name))
		if !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				return errors.New("context already exists")
			}
			return err
		}
		if err = saveContext(dir, name, c); err != nil {
			return err
		}
		return cli.print(c.public(), "")
	case "use", "show":
		if err := o.done(); err != nil {
			return usageError{err}
		}
		c, err := loadContext(dir, name)
		if err != nil {
			return err
		}
		if pos[0] == "use" {
			if err = writeFile(filepath.Join(dir, "current"), []byte(name)); err != nil {
				return err
			}
		}
		return cli.print(c.public(), "")
	default:
		return errors.New("unknown context command")
	}
}

func (cli console) sessionCommand(ctx context.Context, dir, name string, api *client, cmd string, o options) error {
	c := api.connection
	if cmd == "logout" {
		if err := o.done(); err != nil {
			return usageError{err}
		}
		if c.Kind == "platform" {
			who, err := api.verifyToken(ctx, c.Token)
			var denied *apiError
			if err != nil && !(errors.As(err, &denied) && denied.Status == 401) {
				return err
			}
			if err == nil {
				var s struct {
					ID string `json:"id"`
				}
				if json.Unmarshal(who.Data, &s) != nil || !validName(s.ID) {
					return errors.New("invalid platform session")
				}
				r, err := api.request(ctx, "POST", "/v1/platform/sessions/"+s.ID+"/revoke", randomKey(), c.Token, []byte("{}"))
				if err != nil {
					return err
				}
				c.Token = ""
				c.Pending = ""
				if err = saveContext(dir, name, c); err != nil {
					return err
				}
				return cli.print(r.Data, r.RequestID)
			}
		}
		c.Token = ""
		c.SigningKey = ""
		c.Pending = ""
		if err := saveContext(dir, name, c); err != nil {
			return err
		}
		return cli.print(map[string]string{"status": "local_session_removed"}, "")
	}
	sf, ef, kf := o.take("token-file"), o.take("enrollment-file"), o.take("key-file")
	if err := o.done(); err != nil {
		return usageError{err}
	}
	var proof string
	switch cmd {
	case "login":
		if kf != "" {
			if c.Kind != "organization" || sf != "" || ef != "" {
				return errors.New("login --key-file requires an organization context and one identity source")
			}
			path, err := filepath.Abs(kf)
			if err != nil {
				return err
			}
			for attempt := 0; attempt < 2; attempt++ {
				token, err := signPersonal(path, c.Organization)
				if err != nil {
					return err
				}
				who, err := api.verifyToken(ctx, token)
				var rejected *apiError
				if attempt == 0 && errors.As(err, &rejected) && rejected.Status == 401 {
					if err = wait(ctx, time.Second); err != nil {
						return err
					}
					continue
				}
				if err != nil {
					return err
				}
				c.SigningKey, c.Token, c.Pending = path, "", ""
				if err = saveContext(dir, name, c); err != nil {
					return err
				}
				return cli.print(who.Data, who.RequestID)
			}
		}
		if (sf == "") == (ef == "") {
			return errors.New("login requires one of --token-file or --enrollment-file")
		}
		file := sf
		if ef != "" {
			file = ef
		}
		b, err := readSource(file, cli.in, true)
		if err != nil {
			return err
		}
		proof = strings.TrimSpace(string(b))
		if sf != "" {
			who, err := api.verifyToken(ctx, proof)
			if err != nil {
				return err
			}
			c.SigningKey = ""
			c.Token = proof
			c.Pending = ""
			if err = saveContext(dir, name, c); err != nil {
				return err
			}
			return cli.print(who.Data, who.RequestID)
		}
		if !strings.HasPrefix(proof, "acpe_") {
			return errors.New("invalid enrollment proof")
		}
	case "session renew":
		if sf != "" || ef != "" || kf != "" {
			return errors.New("renew uses the context credential")
		}
		proof = c.Token
	default:
		return errors.New("invalid session command")
	}
	if c.Kind != "platform" || proof == "" {
		return errors.New("enrollment and renewal require a platform context and proof")
	}
	if c.Pending == "" {
		c.Pending = "acpp_" + randomKey()
		if err := saveContext(dir, name, c); err != nil {
			return err
		}
	} else {
		// A previous request may have committed before the connection broke.
		who, err := api.verifyToken(ctx, c.Pending)
		if err == nil {
			c.Token, c.Pending = c.Pending, ""
			if err = saveContext(dir, name, c); err != nil {
				return err
			}
			return cli.print(who.Data, who.RequestID)
		}
		var rejected *apiError
		if !errors.As(err, &rejected) || rejected.Status != 401 {
			return err
		}
	}
	hash := sha256.Sum256([]byte(c.Pending))
	digest := hex.EncodeToString(hash[:])
	body, _ := json.Marshal(map[string]any{"token_sha256": digest, "replace_current": true})
	fmt.Fprintf(cli.errout, "context=%s target=%s action=session_exchange\n", name, c.URL)
	r, err := api.request(ctx, "POST", "/v1/platform/sessions", "session-"+digest, proof, body)
	if err != nil {
		return err
	}
	c.Token, c.Pending = c.Pending, ""
	if err = saveContext(dir, name, c); err != nil {
		return err
	}
	return cli.print(r.Data, r.RequestID)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	if err == nil {
		return
	}
	code := 1
	var api *apiError
	var usage usageError
	var failed terminalFailure
	var detail any = err.Error()
	switch {
	case errors.As(err, &api):
		detail = api
		if api.Status == 401 || api.Status == 403 {
			code = 3
		} else {
			code = 4
		}
	case errors.As(err, &usage):
		code = 2
	case errors.As(err, &failed):
		code = 5
	case errors.Is(err, context.Canceled):
		code = 130
	}
	_ = json.NewEncoder(os.Stderr).Encode(map[string]any{"version": 1, "error": detail})
	os.Exit(code)
}
