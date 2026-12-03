package controlplane

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane/transitcrypto"
	"github.com/jackc/pgx/v5"
)

var ErrTransitKey = errors.New("transit key configuration unavailable or mismatched")
var ErrTransitPayload = transitcrypto.ErrPayload

const MaxTransitBytes = 512 << 10

type transitKey struct {
	cipher cipher.AEAD
	hash   [32]byte
}

// Transit holds instance transit keys, distinct from API receipt and volume
// keys. It is not a non-rollback authority and cannot erase ciphertext copies
// in backups. Rotation/activation is explicit; ordinary startup creates nothing.
type Transit struct {
	store     *Store
	active    string
	keys      map[string]transitKey
	retention time.Duration
}

// BoundTo prevents attaching a dispatcher to another control-plane store.
func (t *Transit) BoundTo(s *Store) bool { return t != nil && t.store == s }

func NewTransit(s *Store, active string, keys map[string][]byte, retention time.Duration) (*Transit, error) {
	if s == nil || !catalogName(active) || len(keys) < 1 || len(keys) > 16 || retention < time.Microsecond || retention > 30*24*time.Hour {
		return nil, ErrInput
	}
	t := &Transit{store: s, active: active, keys: make(map[string]transitKey), retention: retention}
	for id, key := range keys {
		if !catalogName(id) || len(key) != 32 {
			return nil, ErrTransitKey
		}
		b, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		c, err := cipher.NewGCM(b)
		if err != nil {
			return nil, err
		}
		t.keys[id] = transitKey{c, sha256.Sum256(key)}
	}
	if _, ok := t.keys[active]; !ok {
		return nil, ErrTransitKey
	}
	return t, nil
}

func (t *Transit) checkKey(ctx context.Context, tx pgx.Tx, id string) (transitKey, error) {
	k, ok := t.keys[id]
	if !ok {
		return k, ErrTransitKey
	}
	var hash []byte
	err := tx.QueryRow(ctx, "SELECT key_hash FROM transit_keys WHERE id=$1 FOR SHARE", id).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !bytes.Equal(hash, k.hash[:]) {
		return k, ErrTransitKey
	}
	return k, err
}

// checkCoverage requires the key of every live content: a payload not purged,
// and an attachment or a produced file not purged, which are sealed with a
// transit key too.
func (t *Transit) checkCoverage(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT key_id FROM transit_payloads WHERE purged_at IS NULL
        UNION SELECT key_id FROM attachments WHERE status<>'purged'
        UNION SELECT key_id FROM produced_files WHERE status<>'purged'
        UNION SELECT key_id FROM corpus_review_files ORDER BY key_id`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err = t.checkKey(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}

// ActivateKeys is an operator-only installation/rotation operation. Existing
// key IDs cannot be rebound, and live payloads require their decryption keys.
// A previously running writer sees the changed active ID and fails closed.
func (t *Transit) ActivateKeys(ctx context.Context) error {
	tx, err := t.store.begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(756610046)"); err != nil {
		return err
	}
	// Exclude writers before inspecting key coverage. Otherwise an old writer
	// could publish a payload under a removed key after this census.
	var current string
	err = tx.QueryRow(ctx, "SELECT active_key_id FROM transit_configuration WHERE singleton FOR UPDATE").Scan(&current)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	ids := make([]string, 0, len(t.keys))
	for id := range t.keys {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		k := t.keys[id]
		if _, err = tx.Exec(ctx, "INSERT INTO transit_keys(id,key_hash) VALUES($1,$2) ON CONFLICT(id) DO NOTHING", id, k.hash[:]); err != nil {
			return err
		}
		if _, err = t.checkKey(ctx, tx, id); err != nil {
			return err
		}
	}
	if err = t.checkCoverage(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO transit_configuration(singleton,active_key_id) VALUES(true,$1) ON CONFLICT(singleton) DO UPDATE SET active_key_id=excluded.active_key_id", t.active); err != nil {
		return err
	}
	return commit(ctx, tx)
}

func (t *Transit) activeKey(ctx context.Context, tx pgx.Tx) (transitKey, error) {
	var id string
	err := tx.QueryRow(ctx, "SELECT active_key_id FROM transit_configuration WHERE singleton FOR SHARE").Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && id != t.active {
		return transitKey{}, ErrTransitKey
	}
	if err != nil {
		return transitKey{}, err
	}
	return t.checkKey(ctx, tx, id)
}

func (t *Transit) CheckKeys(ctx context.Context) error {
	tx, err := t.store.begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if _, err = t.activeKey(ctx, tx); err != nil {
		return err
	}
	if err = t.checkCoverage(ctx, tx); err != nil {
		return err
	}
	return commit(ctx, tx)
}

// TransitKeyUse is what still needs one transit key: content not purged yet
// that it sealed. A key that seals nothing live can leave the configuration of
// the API and the worker; activation and startup refuse to drop any other.
type TransitKeyUse struct {
	ID     string `json:"id"`
	Active bool   `json:"active"`
	// Payloads, Attachments and ProducedFiles count the live content sealed
	// with the key.
	Payloads      int64 `json:"payloads"`
	Attachments   int64 `json:"attachments"`
	ProducedFiles int64 `json:"produced_files"`
	// Undated counts the live content whose purge has no date yet: a payload
	// not delivered, an attachment of an invocation still running, a produced
	// file not yet returned.
	Undated int64 `json:"undated"`
	// PurgeBy is the latest purge date of the dated content; nil when none.
	// The worker's purge passes remove the content shortly after.
	PurgeBy *time.Time `json:"purge_by"`
}

// TransitKeyUsage lists every activated transit key, in ID order, with what
// still needs it. It reads metadata only, never a key or a ciphertext.
func (s *Store) TransitKeyUsage(ctx context.Context) ([]TransitKeyUse, error) {
	rows, err := s.pool.Query(ctx, `SELECT k.id, coalesce(c.active_key_id=k.id,false),
          (SELECT count(*) FROM transit_payloads p WHERE p.key_id=k.id AND p.purged_at IS NULL),
          (SELECT count(*) FROM attachments a WHERE a.key_id=k.id AND a.status<>'purged'),
          (SELECT count(*) FROM produced_files f WHERE f.key_id=k.id AND f.status<>'purged'),
          (SELECT count(*) FROM transit_payloads p WHERE p.key_id=k.id AND p.purged_at IS NULL AND p.purge_after IS NULL)
            + (SELECT count(*) FROM attachments a WHERE a.key_id=k.id AND a.status='attached')
            + (SELECT count(*) FROM produced_files f WHERE f.key_id=k.id AND f.status IN ('uploading','stored')),
          greatest((SELECT max(p.purge_after) FROM transit_payloads p WHERE p.key_id=k.id AND p.purged_at IS NULL),
            (SELECT max(a.expires_at) FROM attachments a WHERE a.key_id=k.id AND a.status='pending'),
            (SELECT max(f.expires_at) FROM produced_files f WHERE f.key_id=k.id AND f.status='ready'))
        FROM transit_keys k LEFT JOIN transit_configuration c ON c.singleton ORDER BY k.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]TransitKeyUse, 0)
	for rows.Next() {
		var k TransitKeyUse
		if err = rows.Scan(&k.ID, &k.Active, &k.Payloads, &k.Attachments, &k.ProducedFiles, &k.Undated, &k.PurgeBy); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

type transitParty = transitcrypto.Party
type transitBinding = transitcrypto.Binding

type TransitReference struct {
	ID   string
	Hash []byte
}

func transitKind(kind string) bool {
	return kind == "instruction" || kind == "instruction_result" || kind == "request" || kind == "reply" || kind == "owner_message" || kind == "stream_chunk"
}

// put is only used inside the domain transaction that creates its immutable
// operation/request reference. It locks all parties before persisting a body.
func (t *Transit) put(ctx context.Context, tx pgx.Tx, kind, reference string, parties []string, body []byte) (TransitReference, error) {
	return t.putOwned(ctx, tx, kind, reference, parties, nil, body)
}

// putOwned is put with the identity bound to each party. A historical owner
// agent is bound to its owner user. A tenant agent has no owner, so the caller
// supplies the requesting principal: private content belongs to whoever asked,
// not to whoever administers the agent (D-02).
func (t *Transit) putOwned(ctx context.Context, tx pgx.Tx, kind, reference string, parties []string, owners map[string]string, body []byte) (TransitReference, error) {
	return t.putSealed(ctx, tx, kind, reference, func(id string) (transitBinding, []byte, error) {
		return t.seal(ctx, tx, id, kind, reference, parties, owners, body)
	})
}

// putChunk is putOwned for a stream's chunk, whose agent the caller read
// without its lock (AppendOutputStreamFromVM): the chunk's transaction holds
// its invocation's rows, which the agent's deletion takes before it purges.
func (t *Transit) putChunk(ctx context.Context, tx pgx.Tx, reference string, a agent, requester string, body []byte) (TransitReference, error) {
	owners := map[string]string{a.ID: requester}
	return t.putSealed(ctx, tx, "stream_chunk", reference, func(id string) (transitBinding, []byte, error) {
		return t.sealFor(ctx, tx, id, "stream_chunk", reference, map[string]agent{a.ID: a}, []string{a.ID}, owners, body)
	})
}

// putSealed stores the payload that seal binds to a new ID, and its parties.
func (t *Transit) putSealed(ctx context.Context, tx pgx.Tx, kind, reference string, seal func(id string) (transitBinding, []byte, error)) (TransitReference, error) {
	binding, encrypted, err := seal(newID("pay"))
	if err != nil {
		return TransitReference{}, err
	}
	_, err = tx.Exec(ctx, "INSERT INTO transit_payloads(id,kind,ref_id,key_id,content_hash,ciphertext) VALUES($1,$2,$3,$4,$5,$6)", binding.ID, kind, reference, binding.KeyID, binding.Hash, encrypted)
	if err != nil {
		return TransitReference{}, err
	}
	for _, p := range binding.Parties {
		if _, err = tx.Exec(ctx, "INSERT INTO transit_parties(payload_id,agent_id,owner_user_id) VALUES($1,$2,$3)", binding.ID, p.Agent, p.Owner); err != nil {
			return TransitReference{}, err
		}
	}
	return TransitReference{binding.ID, binding.Hash}, nil
}

// seal binds body to the payload ID, its kind, its reference and its parties,
// and encrypts it with the active key. It locks the parties' agents.
func (t *Transit) seal(ctx context.Context, tx pgx.Tx, id, kind, reference string, parties []string, owners map[string]string, body []byte) (transitBinding, []byte, error) {
	binding := transitBinding{Version: 1, ID: id, Kind: kind, Reference: reference, KeyID: t.active}
	if !transitKind(kind) || reference == "" || len(reference) > 100 || len(body) < 1 || len(body) > MaxTransitBytes || len(parties) < 1 || len(parties) > 2 {
		return binding, nil, ErrInput
	}
	ids := slices.Clone(parties)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	agents, err := lockAgents(ctx, tx, ids...)
	if err != nil {
		return binding, nil, err
	}
	return t.sealFor(ctx, tx, id, kind, reference, agents, ids, owners, body)
}

// sealFor is seal with the parties' agents read by the caller; ids are the
// sorted parties.
func (t *Transit) sealFor(ctx context.Context, tx pgx.Tx, id, kind, reference string, agents map[string]agent, ids []string, owners map[string]string, body []byte) (transitBinding, []byte, error) {
	binding := transitBinding{Version: 1, ID: id, Kind: kind, Reference: reference, KeyID: t.active}
	if !transitKind(kind) || reference == "" || len(reference) > 100 || len(body) < 1 || len(body) > MaxTransitBytes || len(ids) < 1 || len(ids) > 2 {
		return binding, nil, ErrInput
	}
	for _, id := range ids {
		a, ok := agents[id]
		if !ok {
			return binding, nil, ErrNotFound
		}
		if a.Phase != "LIVE" {
			return binding, nil, ErrUnavailable
		}
		owner := a.Owner
		if a.Tenant != "" {
			if owner = owners[id]; owner == "" {
				return binding, nil, ErrInput
			}
		}
		binding.Parties = append(binding.Parties, transitParty{Agent: id, Owner: owner})
	}
	k, err := t.activeKey(ctx, tx)
	if err != nil {
		return binding, nil, err
	}
	return binding.Seal(k.cipher, body)
}

// putResult stores the result of an instruction. The rerun of an invocation
// that a restore lost replaces the result that the restored database still
// holds: the same payload row, sealed again for the same party, its retention
// clock reset. Any other second result is still refused by the uniqueness of
// the payload.
func (t *Transit) putResult(ctx context.Context, tx pgx.Tx, op, agentID, requester string, body []byte) (TransitReference, error) {
	owners := map[string]string{agentID: requester}
	var old string
	err := tx.QueryRow(ctx, `SELECT p.id FROM transit_payloads p WHERE p.kind='instruction_result' AND p.ref_id=$1
        AND EXISTS(SELECT 1 FROM invocation_reruns r WHERE r.invocation_id=$1 AND r.state='queued') FOR UPDATE OF p`, op).Scan(&old)
	if errors.Is(err, pgx.ErrNoRows) {
		return t.putOwned(ctx, tx, "instruction_result", op, []string{agentID}, owners, body)
	}
	if err != nil {
		return TransitReference{}, err
	}
	binding, encrypted, err := t.seal(ctx, tx, old, "instruction_result", op, []string{agentID}, owners, body)
	if err != nil {
		return TransitReference{}, err
	}
	parties, err := tx.Query(ctx, "SELECT agent_id,owner_user_id FROM transit_parties WHERE payload_id=$1", old)
	if err != nil {
		return TransitReference{}, err
	}
	var bound []transitParty
	for parties.Next() {
		var p transitParty
		if err = parties.Scan(&p.Agent, &p.Owner); err != nil {
			parties.Close()
			return TransitReference{}, err
		}
		bound = append(bound, p)
	}
	parties.Close()
	if err = parties.Err(); err != nil {
		return TransitReference{}, err
	}
	if !slices.Equal(bound, binding.Parties) {
		return TransitReference{}, ErrTransitPayload
	}
	if _, err = tx.Exec(ctx, `UPDATE transit_payloads SET key_id=$2,content_hash=$3,ciphertext=$4,created_at=clock_timestamp(),
        delivered_at=NULL,purge_after=NULL,purged_at=NULL WHERE id=$1`, old, binding.KeyID, binding.Hash, encrypted); err != nil {
		return TransitReference{}, err
	}
	return TransitReference{old, binding.Hash}, nil
}

func payloadParties(ctx context.Context, tx pgx.Tx, id string) ([]transitParty, error) {
	rows, err := tx.Query(ctx, "SELECT agent_id,owner_user_id FROM transit_parties WHERE payload_id=$1 ORDER BY agent_id", id)
	if err != nil {
		return nil, err
	}
	var parties []transitParty
	var ids []string
	for rows.Next() {
		var p transitParty
		if err = rows.Scan(&p.Agent, &p.Owner); err != nil {
			rows.Close()
			return nil, err
		}
		parties = append(parties, p)
		ids = append(ids, p.Agent)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(parties) < 1 || len(parties) > 2 {
		return nil, ErrNotFound
	}
	agents, err := lockAgents(ctx, tx, ids...)
	if err != nil {
		return nil, err
	}
	for _, p := range parties {
		a, ok := agents[p.Agent]
		if !ok || a.Phase != "LIVE" {
			return nil, ErrNotFound
		}
		if a.Tenant == "" && a.Owner != p.Owner {
			return nil, ErrNotFound
		}
		// For a tenant agent the bound identity is the requesting principal, which
		// must still be a principal of the same tenant.
		if a.Tenant != "" {
			var known bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM principals WHERE tenant_id=$1 AND id=$2)`, a.Tenant, p.Owner).Scan(&known); err != nil {
				return nil, err
			}
			if !known {
				return nil, ErrNotFound
			}
		}
	}
	return parties, nil
}

func (t *Transit) read(ctx context.Context, tx pgx.Tx, id string, parties []transitParty) ([]byte, error) {
	return t.readPayload(ctx, tx, id, parties, true)
}

// readPayload is read, with its payload's row locked FOR UPDATE or not. A
// read without the lock, for display only (review R3 #4), reads the
// statement's snapshot: a purge that commits meanwhile hides the content from
// the next read.
func (t *Transit) readPayload(ctx context.Context, tx pgx.Tx, id string, parties []transitParty, lock bool) ([]byte, error) {
	binding := transitBinding{Version: 1, ID: id, Parties: parties}
	var encrypted []byte
	query := `SELECT kind,ref_id,key_id,content_hash,ciphertext FROM transit_payloads WHERE id=$1
        AND purged_at IS NULL AND (purge_after IS NULL OR purge_after>clock_timestamp())`
	if lock {
		query += ` FOR UPDATE`
	}
	err := tx.QueryRow(ctx, query, id).
		Scan(&binding.Kind, &binding.Reference, &binding.KeyID, &binding.Hash, &encrypted)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	k, err := t.checkKey(ctx, tx, binding.KeyID)
	if err != nil {
		return nil, err
	}
	return binding.Open(k.cipher, encrypted)
}

// ReadForOwner is a data-plane read, never an administrative privilege. It
// rechecks the token and current parties in the same transaction as decryption.
func (t *Transit) ReadForOwner(ctx context.Context, p Principal, id string) ([]byte, error) {
	tx, err := t.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if err = authorizePrincipal(ctx, tx, p, "user", "agent:own"); err != nil {
		return nil, err
	}
	// A summary may be bound to a peer for revocation without granting that
	// peer's owner read access. The generic reader must preserve this boundary.
	var permitted bool
	err = tx.QueryRow(ctx, `SELECT kind<>'owner_message' OR EXISTS(SELECT 1 FROM owner_messages m
        WHERE m.payload_id=p.id AND m.id=p.ref_id AND m.owner_user_id=$2)
        FROM transit_payloads p WHERE p.id=$1`, id, p.ID).Scan(&permitted)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !permitted {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	parties, err := payloadParties(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(parties, func(a transitParty) bool { return a.Owner == p.ID }) {
		return nil, ErrNotFound
	}
	body, err := t.read(ctx, tx, id, parties)
	if err != nil {
		return nil, err
	}
	if err = commit(ctx, tx); err != nil {
		clear(body)
		return nil, err
	}
	return body, nil
}

func (t *Transit) delivered(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `UPDATE transit_payloads SET delivered_at=clock_timestamp(),
        purge_after=clock_timestamp()+$2::bigint*interval '1 microsecond' WHERE id=$1 AND delivered_at IS NULL AND purged_at IS NULL`, id, t.retention.Microseconds())
	return err
}

// transitRetentionStart starts, for at most $1 payloads, the retention ($2
// microseconds) of request content that ended without one (PurgeExpired).
// Its two cases are two branches, each a join the planner runs from the
// payloads not yet delivered (transit_payloads_purge_due), never a scan of
// every reply's mailbox entry.
const transitRetentionStart = `UPDATE transit_payloads SET delivered_at=clock_timestamp(),
        purge_after=clock_timestamp()+$2::bigint*interval '1 microsecond' WHERE id IN
        (SELECT t.id FROM transit_payloads t WHERE t.purged_at IS NULL AND t.purge_after IS NULL AND t.id IN (
            SELECT p.id FROM transit_payloads p JOIN agent_requests r ON r.id=p.ref_id AND r.reply_ref=p.id
              WHERE p.purged_at IS NULL AND p.purge_after IS NULL AND p.kind='reply'
                AND EXISTS(SELECT 1 FROM agent_mailboxes m WHERE m.ref_id=r.id AND m.kind='reply' AND m.delivery_state='DEAD')
            UNION ALL
            SELECT p.id FROM transit_payloads p JOIN agent_requests r ON r.id=p.ref_id AND r.payload_ref=p.id
              WHERE p.purged_at IS NULL AND p.purge_after IS NULL AND p.kind='request'
                AND r.state IN ('DECLINED','EXPIRED','CANCELED','FAILED'))
          ORDER BY t.id LIMIT $1 FOR UPDATE SKIP LOCKED)`

// transitPurgeDue clears the ciphertext of at most $1 payloads past their
// purge date, the oldest first (PurgeExpired).
const transitPurgeDue = `UPDATE transit_payloads SET ciphertext=NULL,purged_at=clock_timestamp() WHERE id IN
        (SELECT id FROM transit_payloads WHERE purged_at IS NULL AND purge_after<=clock_timestamp() ORDER BY purge_after,id LIMIT $1 FOR UPDATE SKIP LOCKED)`

// PurgeExpired clears current SQL ciphertext only. Metadata tombstones remain;
// retaining an old backup/key is outside this operation's erasure guarantees.
//
// It first starts the retention of request content that ended without one:
// a reply whose delivery died before ADR 007, or through a retirement without
// the transit, and a request closed before it was delivered (declined,
// canceled, expired or failed). That end is not recorded, so the retention
// starts at the first pass that finds it: never before the end, and within
// one pass of it from then on. Same length as a delivered request's or reply's
// (ADR 007 §7; for a closed request, a default pending the product owner).
func (t *Transit) PurgeExpired(ctx context.Context, limit int) (int64, error) {
	if limit < 1 || limit > 1000 {
		return 0, ErrInput
	}
	tx, err := t.store.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer rollback(tx)
	if _, err = tx.Exec(ctx, transitRetentionStart, limit, t.retention.Microseconds()); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, transitPurgeDue, limit)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), commit(ctx, tx)
}
