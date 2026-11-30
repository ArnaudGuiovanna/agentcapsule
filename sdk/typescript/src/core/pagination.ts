/**
 * Pagination of the API's lists. Every list takes `after` and `limit`. Most
 * answer `{items}` and continue after the last item's identifier (keyset);
 * a few (the audit trail, corpora) answer `{items, next}` with an opaque
 * cursor, present only when more may follow.
 */
import { AgentCapsuleError, InvalidResponseError } from "./errors.js";

/** The query of one page. */
export interface PageQuery {
  after?: string;
  limit: number;
}

/** A list route's answer. */
export interface PageResponse<T> {
  items: T[];
  next?: string | undefined;
}

/** One page, with the cursor of the next one, if any. */
export interface Page<T> {
  items: T[];
  /** Pass it as `after` to read the next page; undefined on the last one. */
  nextCursor: string | undefined;
}

/**
 * How the next page's cursor is found: "next" for the routes that answer a
 * `next` field, or a function giving an item's identifier for keyset routes.
 * Default: the item's `id`.
 */
export type CursorStrategy<T> = "next" | ((item: T) => string);

export interface PaginateOptions<T> {
  /** Items per request, 1 to 200 (100 at most on some routes). Default 100. */
  pageSize?: number | undefined;
  /** Start after this cursor. */
  after?: string | undefined;
  cursor?: CursorStrategy<T> | undefined;
}

export const DEFAULT_PAGE_SIZE = 100;

function itemId(item: unknown): string {
  const id = (item as { id?: unknown } | null)?.id;
  if (typeof id !== "string" || id === "") {
    throw new InvalidResponseError("invalid_response", "a list item has no identifier to continue after", 200);
  }
  return id;
}

/** Turns a list answer into a page with the next cursor. */
export function toPage<T>(response: PageResponse<T>, limit: number, cursor: CursorStrategy<T> = itemId): Page<T> {
  if (!response || !Array.isArray(response.items)) {
    throw new InvalidResponseError("invalid_response", "a list answer has no items", 200);
  }
  const { items } = response;
  if (cursor === "next") {
    const next = typeof response.next === "string" && response.next !== "" ? response.next : undefined;
    return { items, nextCursor: next };
  }
  const last = items[items.length - 1];
  return { items, nextCursor: items.length >= limit && last !== undefined ? cursor(last) : undefined };
}

function checkPageSize(pageSize: number): number {
  if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > 200) {
    throw new AgentCapsuleError("invalid_argument", "the page size is an integer from 1 to 200");
  }
  return pageSize;
}

/**
 * Reads a list page by page; `fetchPage` reads one page for a query. Stops
 * on a page shorter than the page size, or without a `next` cursor.
 */
export function paginatePages<T>(fetchPage: (query: PageQuery) => Promise<PageResponse<T>>, options: PaginateOptions<T> = {}): AsyncIterableIterator<Page<T>> {
  const limit = checkPageSize(options.pageSize ?? DEFAULT_PAGE_SIZE);
  const cursor = options.cursor ?? itemId;
  async function* pages(): AsyncGenerator<Page<T>, void, undefined> {
    let after = options.after;
    const seen = new Set<string>();
    for (;;) {
      const query: PageQuery = after === undefined ? { limit } : { after, limit };
      const page = toPage(await fetchPage(query), limit, cursor);
      yield page;
      if (page.nextCursor === undefined) return;
      if (seen.has(page.nextCursor)) {
        throw new InvalidResponseError("invalid_response", "the list's cursor does not advance", 200);
      }
      seen.add(page.nextCursor);
      after = page.nextCursor;
    }
  }
  return pages();
}

/** Reads a list item by item; see {@link paginatePages}. */
export function paginate<T>(fetchPage: (query: PageQuery) => Promise<PageResponse<T>>, options: PaginateOptions<T> = {}): AsyncIterableIterator<T> {
  const pages = paginatePages(fetchPage, options);
  async function* items(): AsyncGenerator<T, void, undefined> {
    for await (const page of pages) yield* page.items;
  }
  return items();
}
