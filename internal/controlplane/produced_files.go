package controlplane

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
	"github.com/jackc/pgx/v5"
)

// Files an agent returns with an invocation's answer (ADR 025). The agent's
// adapter declares each file while the invocation works, then sends it in
// segments, in order; each segment is sealed with the transit key active at
// the declaration. The host keeps the SHA-256 state of what it stored and
// checks the digest at the last segment. The completion names the files it
// returns: they become readable, by the invocation's requester only, under the
// result's rule, for ProducedFileRetention.

const (
	// ProducedFileRetention is how long a returned file stays readable after
	// its invocation completed (ADR 025, question 1).
	ProducedFileRetention = 7 * 24 * time.Hour
	// Produced file storage an organization may hold at once, unless it set
	// another (queue_limits.max_produced_file_bytes, migration 0088).
	defaultMaxProducedFileBytes int64 = 10 << 30
	// producedRecheckSegments is how often a download checks its reader's
	// rights again: every 16 segments (8 MiB), and after a seek.
	producedRecheckSegments = 16
	// producedEraseSegments bounds the segments one purge pass deletes.
	producedEraseSegments = 256
)

// ProducedFile is metadata only. Content never leaves through this type.
type ProducedFile struct {
	ID          string    `json:"id"`
	OperationID string    `json:"invocation_id"`
	Name        string    `json:"name"`
	MediaType   string    `json:"media_type"`
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// producedBinding authenticates each sealed segment to exactly one file,
// position, attempt, organization, agent and requester.
type producedBinding struct {
	Domain    string `json:"domain"`
	Version   int    `json:"version"`
	ID        string `json:"id"`
	Tenant    string `json:"tenant"`
	Agent     string `json:"agent"`
	Operation string `json:"operation"`
	Attempt   int    `json:"attempt"`
	Requester string `json:"requester"`
	KeyID     string `json:"key_id"`
	Index     int    `json:"index"`
	Segments  int    `json:"segments"`
	Size      int64  `json:"size"`
	Hash      string `json:"sha256"`
}

func (b producedBinding) aad() []byte {
	b.Domain, b.Version = "agentcapsule.produced-file-segment", 1
	out, _ := json.Marshal(b)
	return out
}

// segmentLength is the plaintext length of segment index of a file of size bytes.
func producedSegmentLength(size int64, index int) int {
	return int(min(size-int64(index)*wire.ProducedSegmentBytes, wire.ProducedSegmentBytes))
}

func newProducedFileID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "file_" + hex.EncodeToString(b[:])
}

// producedWork is the invocation a file belongs to, as the agent's calls see
// it: it must work on the file's attempt.
type producedWork struct {
	status    string
	requester string
	working   bool
	keyed     bool
	due       bool
	attempt   int
}

func lockProducedWork(ctx context.Context, tx pgx.Tx, op, agentID string) (producedWork, error) {
	var w producedWork
	err := tx.QueryRow(ctx, `SELECT o.status,coalesce(o.requested_by_principal_id,''),i.working_since IS NOT NULL,i.completion_key IS NOT NULL,
            coalesce(i.result_due_at<=clock_timestamp(),false),i.attempt
        FROM owner_instructions i JOIN platform_operations o ON o.id=i.operation_id
        WHERE i.operation_id=$1 AND o.agent_id=$2 AND o.kind='instruction' FOR SHARE OF i,o`, op, agentID).
		Scan(&w.status, &w.requester, &w.working, &w.keyed, &w.due, &w.attempt)
	if errors.Is(err, pgx.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

// open is why the agent may not send a file for this invocation now, as a
// completion would be refused: nil while it works, before its due time.
func (w producedWork) open() error {
	switch {
	case !w.working:
		return ErrTransition
	case w.status == "FAILED":
		return ErrExpired
	case w.status != "RUNNING" || w.keyed:
		return ErrTransition
	case w.due:
		return ErrExpired
	}
	return nil
}

type producedRow struct {
	id, tenant, agent, op, requester, name, keyID, status string
	attempt, segments, received                           int
	size                                                  int64
	sum, state                                            []byte
}

const producedRowColumns = `id,tenant_id,agent_id,operation_id,requester_principal_id,name,key_id,status,attempt,segments,received,size_bytes,sha256,hash_state`

func scanProducedRow(row pgx.Row) (producedRow, error) {
	var f producedRow
	err := row.Scan(&f.id, &f.tenant, &f.agent, &f.op, &f.requester, &f.name, &f.keyID, &f.status, &f.attempt, &f.segments, &f.received, &f.size, &f.sum, &f.state)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return f, err
}

func (f producedRow) receipt() wire.ProducedReceipt {
	state := wire.ProducedUploading
	if f.received == f.segments {
		state = wire.ProducedStored
	}
	return wire.ProducedReceipt{FileID: f.id, Segments: f.segments, Received: f.received, State: state}
}

func (f producedRow) binding(index int) producedBinding {
	return producedBinding{ID: f.id, Tenant: f.tenant, Agent: f.agent, Operation: f.op, Attempt: f.attempt, Requester: f.requester,
		KeyID: f.keyID, Index: index, Segments: f.segments, Size: f.size, Hash: hex.EncodeToString(f.sum)}
}

// DeclareProducedFileFromVM declares a file of a working invocation, from its
// agent's current boot, or finds the one already declared at its position for
// this attempt with the same name, size and digest. A new file reserves its
// size under the organization's limit.
func (t *Transit) DeclareProducedFileFromVM(ctx context.Context, caller VMCaller, in wire.ProducedFile) (wire.ProducedReceipt, error) {
	var out wire.ProducedReceipt
	if caller.AgentID == "" || in.Validate() != nil {
		return out, ErrInput
	}
	digest, _ := hex.DecodeString(in.SHA256)
	tx, err := t.store.begin(ctx)
	if err != nil {
		return out, err
	}
	defer rollback(tx)
	agents, err := streamAgent(ctx, tx, caller.AgentID)
	if err != nil {
		return out, err
	}
	if err = authorizeVM(ctx, tx, &caller, agents); err != nil {
		return out, err
	}
	tenant := agents[caller.AgentID].Tenant
	w, err := lockProducedWork(ctx, tx, in.OperationID, caller.AgentID)
	if err != nil {
		return out, err
	}
	if err = w.open(); err != nil {
		return out, err
	}
	if tenant == "" || w.requester == "" {
		return out, ErrNotFound // an owner's historical agent: no produced files
	}
	// Declarations of one organization serialize here: two cannot both take
	// the last bytes of its storage, nor both create the same position.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "produced-quota/"+tenant); err != nil {
		return out, err
	}
	f, err := scanProducedRow(tx.QueryRow(ctx, `SELECT `+producedRowColumns+` FROM produced_files
        WHERE operation_id=$1 AND attempt=$2 AND position=$3 FOR UPDATE`, in.OperationID, w.attempt, in.Position))
	if err == nil {
		if f.status == "purged" || f.name != in.Name || f.size != in.Size || !bytes.Equal(f.sum, digest) {
			return out, ErrConflict
		}
		return f.receipt(), commit(ctx, tx)
	}
	if !errors.Is(err, ErrNotFound) {
		return out, err
	}
	var count int
	var bytesUsed int64
	if err = tx.QueryRow(ctx, `SELECT count(*),coalesce(sum(size_bytes),0) FROM produced_files WHERE operation_id=$1 AND attempt=$2 AND status<>'purged'`,
		in.OperationID, w.attempt).Scan(&count, &bytesUsed); err != nil {
		return out, err
	}
	if count >= wire.MaxProducedFiles || bytesUsed+in.Size > wire.MaxProducedBytes {
		return out, ErrInput
	}
	limit, err := producedLimit(ctx, tx, tenant)
	if err != nil {
		return out, err
	}
	// A purged file counts until a purge pass erased its segments (review
	// R1 #5): the quota bounds what the organization holds on the host's
	// disk, however fast its files are purged.
	var used int64
	if err = tx.QueryRow(ctx, `SELECT (SELECT coalesce(sum(size_bytes),0) FROM produced_files WHERE tenant_id=$1 AND status<>'purged')
            + (SELECT coalesce(sum(size_bytes),0) FROM produced_files WHERE tenant_id=$1 AND status='purged' AND NOT erased)`, tenant).Scan(&used); err != nil {
		return out, err
	}
	if used+in.Size > limit {
		return out, ErrStorageQuota
	}
	if _, err = t.activeKey(ctx, tx); err != nil {
		return out, err
	}
	state, err := sha256.New().(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return out, err
	}
	f = producedRow{id: newProducedFileID(), segments: wire.ProducedSegments(in.Size)}
	if _, err = tx.Exec(ctx, `INSERT INTO produced_files(id,tenant_id,agent_id,operation_id,attempt,position,requester_principal_id,name,media_type,
            size_bytes,sha256,key_id,segments,hash_state) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		f.id, tenant, caller.AgentID, in.OperationID, w.attempt, in.Position, w.requester, in.Name, ProducedMediaType(in.Name),
		in.Size, digest, t.active, f.segments, state); err != nil {
		return out, err
	}
	return f.receipt(), commit(ctx, tx)
}

func producedLimit(ctx context.Context, tx pgx.Tx, tenant string) (int64, error) {
	limit := defaultMaxProducedFileBytes
	err := tx.QueryRow(ctx, `SELECT max_produced_file_bytes FROM queue_limits WHERE tenant_id=$1`, tenant).Scan(&limit)
	if errors.Is(err, pgx.ErrNoRows) {
		return defaultMaxProducedFileBytes, nil
	}
	return limit, err
}

// WriteProducedSegmentFromVM stores the next segment of a file being sent, in
// its own transaction, after checking again the boot, the invocation's state
// and its attempt. A segment already stored is acknowledged unchanged; one
// beyond the next is refused. At the last segment the stored bytes' digest
// must be the declared one: otherwise the file is purged and refused.
func (t *Transit) WriteProducedSegmentFromVM(ctx context.Context, caller VMCaller, in wire.ProducedSegment) (wire.ProducedReceipt, error) {
	var out wire.ProducedReceipt
	if caller.AgentID == "" || in.Validate() != nil {
		return out, ErrInput
	}
	tx, err := t.store.begin(ctx)
	if err != nil {
		return out, err
	}
	defer rollback(tx)
	agents, err := streamAgent(ctx, tx, caller.AgentID)
	if err != nil {
		return out, err
	}
	if err = authorizeVM(ctx, tx, &caller, agents); err != nil {
		return out, err
	}
	var op string
	err = tx.QueryRow(ctx, `SELECT operation_id FROM produced_files WHERE id=$1 AND agent_id=$2`, in.FileID, caller.AgentID).Scan(&op)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	// The invocation's rows first, then the file's: the order of a completion.
	w, err := lockProducedWork(ctx, tx, op, caller.AgentID)
	if err != nil {
		return out, err
	}
	if err = w.open(); err != nil {
		return out, err
	}
	f, err := scanProducedRow(tx.QueryRow(ctx, `SELECT `+producedRowColumns+` FROM produced_files WHERE id=$1 FOR UPDATE`, in.FileID))
	if err != nil {
		return out, err
	}
	switch {
	case f.attempt != w.attempt:
		return out, ErrTransition // a file of an earlier attempt
	case f.status == "purged":
		return out, ErrConflict
	case in.Index >= f.segments || len(in.Data) != producedSegmentLength(f.size, in.Index):
		return out, ErrInput
	case in.Index < f.received:
		return f.receipt(), commit(ctx, tx) // stored already: an answer was lost
	case in.Index > f.received:
		return out, ErrInput
	}
	h := sha256.New()
	if err = h.(encoding.BinaryUnmarshaler).UnmarshalBinary(f.state); err != nil {
		return out, ErrTransitPayload
	}
	_, _ = h.Write(in.Data)
	k, err := t.checkKey(ctx, tx, f.keyID)
	if err != nil {
		return out, err
	}
	nonce := make([]byte, k.cipher.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return out, err
	}
	sealed := k.cipher.Seal(nonce, nonce, in.Data, f.binding(in.Index).aad())
	if _, err = tx.Exec(ctx, `INSERT INTO produced_file_segments(file_id,idx,ciphertext) VALUES($1,$2,$3)`, f.id, in.Index, sealed); err != nil {
		return out, err
	}
	f.received++
	if f.received < f.segments {
		state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			return out, err
		}
		if _, err = tx.Exec(ctx, `UPDATE produced_files SET received=$2,hash_state=$3 WHERE id=$1`, f.id, f.received, state); err != nil {
			return out, err
		}
		return f.receipt(), commit(ctx, tx)
	}
	if !bytes.Equal(h.Sum(nil), f.sum) {
		// The bytes changed while they were sent: nothing of them is kept.
		if _, err = tx.Exec(ctx, `UPDATE produced_files SET status='purged',purged_at=clock_timestamp(),hash_state=NULL WHERE id=$1`, f.id); err != nil {
			return out, err
		}
		if err = commit(ctx, tx); err != nil {
			return out, err
		}
		return out, ErrConflict
	}
	if _, err = tx.Exec(ctx, `UPDATE produced_files SET received=$2,status='stored',stored_at=clock_timestamp(),hash_state=NULL WHERE id=$1`,
		f.id, f.received); err != nil {
		return out, err
	}
	return f.receipt(), commit(ctx, tx)
}

// settleProducedFiles applies an invocation's outcome to its files, in the
// completion's transaction: the files a completed outcome names become
// readable, and every other file of the invocation is purged (not named, not
// finished, of an earlier attempt, or of a failed outcome).
func settleProducedFiles(ctx context.Context, tx pgx.Tx, op string, attempt int, in wire.InvocationCompletion) error {
	keep := []string{}
	if in.Outcome == "completed" && len(in.Files) > 0 {
		keep = in.Files
		tag, err := tx.Exec(ctx, `UPDATE produced_files SET status='ready',ready_at=clock_timestamp(),
                expires_at=clock_timestamp()+$4::bigint*interval '1 microsecond'
            WHERE id=ANY($1) AND operation_id=$2 AND attempt=$3 AND status='stored'`, keep, op, attempt, ProducedFileRetention.Microseconds())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != int64(len(keep)) {
			return ErrInput
		}
	}
	_, err := tx.Exec(ctx, `UPDATE produced_files SET status='purged',purged_at=clock_timestamp(),hash_state=NULL
        WHERE operation_id=$1 AND status<>'purged' AND NOT (id=ANY($2))`, op, keep)
	return err
}

// purgeAgentProducedFiles makes an agent's files unreadable at once, in its
// deletion's transaction; the purge passes erase their segments.
func purgeAgentProducedFiles(ctx context.Context, tx pgx.Tx, agentID string) error {
	_, err := tx.Exec(ctx, `UPDATE produced_files SET status='purged',purged_at=clock_timestamp(),hash_state=NULL WHERE agent_id=$1 AND status<>'purged'`, agentID)
	return err
}

// producedPurgeDue selects at most $2 files not purged that nobody may read
// any more, as of $1 (the database clock when NULL): a returned file past its
// expiry, or whose result was purged, or of an earlier attempt that ended
// without a result; a file still being sent, or stored but not named, whose
// invocation no longer works on its attempt; any file of an agent on its way
// out.
const producedPurgeDue = `SELECT f.id FROM produced_files f JOIN agents g ON g.id=f.agent_id
        JOIN owner_instructions i ON i.operation_id=f.operation_id JOIN platform_operations o ON o.id=f.operation_id
    WHERE f.status<>'purged' AND (
        g.phase IN ('QUIESCING','DELETING','DELETED')
        OR (f.status='ready' AND (f.expires_at<=` + dbNow + `
            OR EXISTS(SELECT 1 FROM transit_payloads t WHERE t.id=i.result_payload_id AND t.purged_at IS NOT NULL)
            OR (f.attempt<>i.attempt AND o.status IN ('FAILED','CANCELED'))))
        OR (f.status IN ('uploading','stored') AND NOT (f.attempt=i.attempt AND ` + workingFilter + `)))
    ORDER BY f.id LIMIT $2 FOR UPDATE OF f SKIP LOCKED`

// PurgeProducedFiles marks purged, at most limit at a time, the files nobody
// may read any more, then deletes the segments of purged files, a bounded
// number per pass. A file's row stays, erased, until the retention of
// finished records deletes it with its invocation. It returns how many files
// it purged.
func (s *Store) PurgeProducedFiles(ctx context.Context, now *time.Time, limit int) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, ErrInput
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer rollback(tx)
	rows, err := tx.Query(ctx, producedPurgeDue, nowArg(now), limit)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	if len(ids) > 0 {
		if _, err = tx.Exec(ctx, `UPDATE produced_files SET status='purged',purged_at=clock_timestamp(),hash_state=NULL WHERE id=ANY($1)`, ids); err != nil {
			return 0, err
		}
	}
	if err = commit(ctx, tx); err != nil {
		return 0, err
	}
	return len(ids), s.eraseProducedSegments(ctx, producedEraseSegments)
}

// eraseProducedSegments deletes at most budget segments of purged files, the
// oldest purges first, and marks erased the files left without any.
func (s *Store) eraseProducedSegments(ctx context.Context, budget int) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	rows, err := tx.Query(ctx, `SELECT id FROM produced_files WHERE status='purged' AND NOT erased ORDER BY purged_at,id LIMIT 16 FOR UPDATE OF produced_files SKIP LOCKED`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if budget < 1 {
			break
		}
		tag, err := tx.Exec(ctx, `DELETE FROM produced_file_segments WHERE file_id=$1 AND idx IN
            (SELECT idx FROM produced_file_segments WHERE file_id=$1 ORDER BY idx LIMIT $2)`, id, budget)
		if err != nil {
			return err
		}
		budget -= int(tag.RowsAffected())
		if _, err = tx.Exec(ctx, `UPDATE produced_files SET erased=true WHERE id=$1
            AND NOT EXISTS(SELECT 1 FROM produced_file_segments WHERE file_id=$1)`, id); err != nil {
			return err
		}
	}
	return commit(ctx, tx)
}

// producedForReader selects the files that principal $3 of organization $2
// may read now, by the rule of the invocation's result: its requester, the
// invocation completed (or lost with its result held), the result not
// purged, the file returned and not expired. $1 is a file ID, or NULL with
// $4 an invocation.
const producedForReader = `SELECT f.id,f.operation_id,f.name,f.media_type,f.size_bytes,encode(f.sha256,'hex'),f.created_at,f.expires_at,
        f.agent_id,f.attempt,f.key_id,f.segments,f.requester_principal_id
    FROM produced_files f JOIN platform_operations o ON o.id=f.operation_id JOIN owner_instructions i ON i.operation_id=o.id
        JOIN agents a ON a.id=o.agent_id
        JOIN transit_payloads payload ON payload.id=i.result_payload_id AND payload.kind='instruction_result' AND payload.ref_id=o.id` + rerunJoins + `
    WHERE ($1::text IS NULL OR f.id=$1) AND ($4::text IS NULL OR f.operation_id=$4) AND f.tenant_id=$2 AND a.tenant_id=$2
      AND f.requester_principal_id=$3 AND o.requested_by_principal_id=$3 AND o.kind='instruction'
      AND (o.status='SUCCEEDED' OR ` + lostCondition + `) AND payload.purged_at IS NULL
      AND f.status='ready' AND f.expires_at>clock_timestamp()
    ORDER BY f.position`

type readableFile struct {
	ProducedFile
	agent, keyID, requester string
	attempt, segments       int
	tenant                  string
}

func readableFiles(ctx context.Context, tx pgx.Tx, p Principal, id, operation *string) ([]readableFile, error) {
	rows, err := tx.Query(ctx, producedForReader, id, p.TenantID, p.ID, operation)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (readableFile, error) {
		v := readableFile{tenant: p.TenantID}
		err := row.Scan(&v.ID, &v.OperationID, &v.Name, &v.MediaType, &v.Size, &v.SHA256, &v.CreatedAt, &v.ExpiresAt,
			&v.agent, &v.attempt, &v.keyID, &v.segments, &v.requester)
		return v, err
	})
}

// InvocationFiles lists the files an invocation returned, for its requester
// while they hold read_content on its agent (ADR 025 §6). An invocation they
// may not read is ErrNotFound; one that returned no file, or not yet, has an
// empty list.
func (c *AgentCatalog) InvocationFiles(ctx context.Context, p Principal, operation string) ([]ProducedFile, error) {
	if p.Kind != "tenant" || !validOrganizationText(operation, 100) {
		return nil, ErrNotFound
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if err = readable(ctx, tx, p); err != nil {
		return nil, err
	}
	var agentID string
	err = tx.QueryRow(ctx, `SELECT o.agent_id FROM platform_operations o JOIN agents a ON a.id=o.agent_id
        WHERE o.id=$1 AND a.tenant_id=$2 AND o.requested_by_principal_id=$3 AND o.kind='instruction'`, operation, p.TenantID, p.ID).Scan(&agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err = mayReadAgentContent(ctx, tx, p, agentID); err != nil {
		return nil, err
	}
	files, err := readableFiles(ctx, tx, p, nil, &operation)
	if err != nil {
		return nil, err
	}
	out := make([]ProducedFile, len(files))
	for i, f := range files {
		out[i] = f.ProducedFile
	}
	return out, commit(ctx, tx)
}

// producedFileForReader is file id if p may read it now.
func producedFileForReader(ctx context.Context, tx pgx.Tx, p Principal, id string) (readableFile, error) {
	if err := readable(ctx, tx, p); err != nil {
		return readableFile{}, err
	}
	files, err := readableFiles(ctx, tx, p, &id, nil)
	if err != nil {
		return readableFile{}, err
	}
	if len(files) != 1 {
		return readableFile{}, ErrNotFound
	}
	if err = mayReadAgentContent(ctx, tx, p, files[0].agent); err != nil {
		return readableFile{}, err
	}
	return files[0], nil
}

// OpenProducedFile opens a file for reading by p, under the rule of
// InvocationFiles. The reader holds one decrypted segment at a time and reads
// each in its own short transaction; it checks p's rights again every 16
// segments and after a seek. Any refusal is ErrNotFound.
func (c *AgentCatalog) OpenProducedFile(ctx context.Context, p Principal, id string) (*ProducedFileReader, error) {
	if c.transit == nil {
		return nil, ErrTransitKey
	}
	if p.Kind != "tenant" || !wire.ValidProducedFileID(id) {
		return nil, ErrNotFound
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	f, err := producedFileForReader(ctx, tx, p, id)
	if err != nil {
		return nil, notFoundUnlessFault(err)
	}
	if err = commit(ctx, tx); err != nil {
		return nil, err
	}
	return &ProducedFileReader{ctx: ctx, catalog: c, principal: p, file: f, current: -1, hash: sha256.New(), commitRead: commit}, nil
}

// notFoundUnlessFault turns every refusal into ErrNotFound: a reader learns
// nothing about why a file opens nothing. Faults of the store stay.
func notFoundUnlessFault(err error) error {
	if errors.Is(err, ErrAuthentication) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrInput) {
		return ErrNotFound
	}
	return err
}

// ProducedFileReader reads a produced file as a stream: io.ReadSeekCloser,
// usable with http.ServeContent for ranges. It is not safe for concurrent use.
type ProducedFileReader struct {
	ctx       context.Context
	catalog   *AgentCatalog
	principal Principal
	file      readableFile
	offset    int64
	current   int    // the index of segment, or -1
	segment   []byte // decrypted
	unchecked int    // segments read since the last check of the rights
	moved     bool   // a seek since the last check
	// hash covers segments 0 to hashed-1 while they are read in order, so
	// that a whole read is checked against the file's digest before its last
	// bytes are given out.
	hash   hash.Hash
	hashed int
	closed bool
	// commitRead ends each segment's transaction: commit, or a test's.
	commitRead func(context.Context, pgx.Tx) error
}

// File is the file's metadata.
func (r *ProducedFileReader) File() ProducedFile { return r.file.ProducedFile }

func (r *ProducedFileReader) Read(b []byte) (int, error) {
	if r.closed {
		return 0, ErrNotFound
	}
	if r.offset >= r.file.Size {
		return 0, io.EOF
	}
	index := int(r.offset / wire.ProducedSegmentBytes)
	if index != r.current {
		if err := r.load(index); err != nil {
			return 0, err
		}
	}
	n := copy(b, r.segment[r.offset-int64(index)*wire.ProducedSegmentBytes:])
	r.offset += int64(n)
	return n, nil
}

func (r *ProducedFileReader) Seek(offset int64, whence int) (int64, error) {
	if r.closed {
		return 0, ErrNotFound
	}
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += r.offset
	case io.SeekEnd:
		offset += r.file.Size
	default:
		return 0, ErrInput
	}
	if offset < 0 {
		return 0, ErrInput
	}
	if offset != r.offset {
		r.moved = true
	}
	r.offset = offset
	return offset, nil
}

// Close clears the decrypted segment.
func (r *ProducedFileReader) Close() error {
	clear(r.segment)
	r.segment, r.closed = nil, true
	return nil
}

// load decrypts segment index into the reader, after checking the rights
// again when due, and the file's digest when it is the last of a read in
// order from the start.
func (r *ProducedFileReader) load(index int) error {
	c := r.catalog
	tx, err := c.accounts.store.begin(r.ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	checked := r.moved || r.unchecked >= producedRecheckSegments
	if checked {
		if _, err = producedFileForReader(r.ctx, tx, r.principal, r.file.ID); err != nil {
			return notFoundUnlessFault(err)
		}
	}
	var sealed []byte
	err = tx.QueryRow(r.ctx, `SELECT s.ciphertext FROM produced_file_segments s JOIN produced_files f ON f.id=s.file_id
        WHERE s.file_id=$1 AND s.idx=$2 AND f.status='ready' AND f.expires_at>clock_timestamp()`, r.file.ID, index).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	k, err := c.transit.checkKey(r.ctx, tx, r.file.keyID)
	if err != nil {
		return err
	}
	n := k.cipher.NonceSize()
	if len(sealed) < n+k.cipher.Overhead() {
		return ErrTransitPayload
	}
	sum, _ := hex.DecodeString(r.file.SHA256)
	b := producedBinding{ID: r.file.ID, Tenant: r.file.tenant, Agent: r.file.agent, Operation: r.file.OperationID, Attempt: r.file.attempt,
		Requester: r.file.requester, KeyID: r.file.keyID, Index: index, Segments: r.file.segments, Size: r.file.Size, Hash: hex.EncodeToString(sum)}
	plain, err := k.cipher.Open(r.segment[:0], sealed[:n], sealed[n:], b.aad())
	if err != nil || len(plain) != producedSegmentLength(r.file.Size, index) {
		clear(plain)
		r.current = -1
		return ErrTransitPayload
	}
	if err = r.commitRead(r.ctx, tx); err != nil {
		clear(plain)
		r.current = -1
		return err
	}
	// The reader's state moves only with a committed read (review R1 #6):
	// a segment read again after a failed commit is hashed once.
	if checked {
		r.moved, r.unchecked = false, 0
	}
	if r.hash != nil && index == r.hashed {
		_, _ = r.hash.Write(plain)
		r.hashed++
		if r.hashed == r.file.segments && hex.EncodeToString(r.hash.Sum(nil)) != r.file.SHA256 {
			// The reader reads nothing more: a read again would no longer
			// be in order, and would skip the check.
			clear(plain)
			r.current, r.closed = -1, true
			return ErrTransitPayload
		}
	} else {
		r.hash = nil // not read in order from the start: each segment is still authenticated
	}
	r.segment, r.current = plain, index
	r.unchecked++
	return nil
}
