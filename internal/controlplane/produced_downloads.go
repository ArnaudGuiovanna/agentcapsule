package controlplane

import (
	"context"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// Download links to the files an agent returns (ADR 025 §7). A link to a
// produced file is a download link like the others (download_links.go): sealed,
// short, bound to the credential that minted it, narrowed to
// agent:content:read, and checked again at each use. Only its serving
// differs: the API streams the file from a ProducedFileReader, never from
// Download.Body, because a file may hold 1 GiB.

// producedLinkPurpose is the purpose sealed in a link to a produced file.
const producedLinkPurpose = "produced_file"

// ProducedFileLink mints a link to file id of invocation operation, for its
// requester, under the rule of InvocationFiles (ADR 025 §6). Anything else is
// ErrNotFound.
func (c *AgentCatalog) ProducedFileLink(ctx context.Context, p Principal, operation, id string, ttlSeconds int) (DownloadLink, error) {
	ttl, err := linkTTL(ttlSeconds)
	if err != nil {
		return DownloadLink{}, err
	}
	if p.Kind != "tenant" || !validOrganizationText(operation, 100) || !wire.ValidProducedFileID(id) {
		return DownloadLink{}, ErrNotFound
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return DownloadLink{}, err
	}
	defer rollback(tx)
	f, err := producedFileForReader(ctx, tx, p, id)
	if err != nil {
		return DownloadLink{}, err
	}
	if f.OperationID != operation {
		return DownloadLink{}, ErrNotFound
	}
	if err = commit(ctx, tx); err != nil {
		return DownloadLink{}, err
	}
	return c.accounts.seal(p, producedLinkPurpose, id, ttl, time.Now())
}

// StreamsDownload reports whether a valid, unexpired link opens a produced
// file, which the API serves as a stream with OpenProducedDownload rather
// than with OpenDownload. It reads the link's seal alone: no database work.
func (c *AgentCatalog) StreamsDownload(token string) bool {
	_, claims, err := c.accounts.open(token, time.Now())
	return err == nil && claims.Purpose == producedLinkPurpose
}

// OpenProducedDownload opens the produced file a link names, after checking
// its seal, its expiry, its credential and the person's rights, as of now.
// The reader checks the rights again as it reads (ADR 025 §7): a revoked
// credential, member, assignment or file ends the download at its next
// check. The credential's own expiry, checked here, no longer ends a
// download in progress before until, which the API sets to the most a
// download may last: a short-lived access token must not cut a large file.
// Any refusal is ErrNotFound.
func (c *AgentCatalog) OpenProducedDownload(ctx context.Context, token string, until time.Time) (*ProducedFileReader, error) {
	p, claims, err := c.accounts.open(token, time.Now())
	if err != nil {
		return nil, err
	}
	if claims.Purpose != producedLinkPurpose {
		return nil, ErrNotFound
	}
	r, err := c.OpenProducedFile(ctx, p, claims.Resource)
	if err != nil {
		return nil, err
	}
	r.principal = p.heldUntil(until)
	return r, nil
}

// heldUntil is p whose credential does not expire before until: a delegated
// or application token's own expiry moves, and every other check of the
// credential stands (its revocation, its trust, its issuer's minimum issue
// time, the application, the member). A service token's expiry is the
// database's and does not move.
func (p Principal) heldUntil(until time.Time) Principal {
	switch {
	case p.delegation != nil:
		v := *p.delegation
		if v.ExpiresAt.Before(until) {
			v.ExpiresAt = until
		}
		p.delegation = &v
	case p.app != nil:
		a := *p.app
		if a.Expires.Before(until) {
			a.Expires = until
		}
		p.app = &a
	}
	return p
}
