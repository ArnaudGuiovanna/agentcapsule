// Requests between agents, as each side sees them (ADR 026, v0.1.22): the
// recipient's owner and the requester. Types from the generated contract.
import type { components } from "../generated/openapi.js";
import type { RequestControl } from "../core/transport.js";

type Schemas = components["schemas"];

/** Whether a request carries a brief, and whether its requester shared it. */
export type BriefStatus = Schemas["BriefStatus"];

/**
 * A request an agent received, as its owner (read_content) sees it. Since
 * v0.1.26, `sender_name` is the sending agent's current name.
 */
export type ReceivedRequest = Schemas["ReceivedRequest"];

/**
 * A request the person's invocation sent; brief and reply on the single read
 * only. Since v0.1.26, `sender_name` and `recipient_name` are the agents'
 * current names.
 */
export type SentRequest = Schemas["SentRequest"];

/** One step of the recipient's work: a tool's start or end, never its arguments. */
export type RequestStep = Schemas["RequestStep"];

/** What the recipient's run changed in its workspace, and its outcome. */
export type RequestJournal = Schemas["RequestJournal"];

/** A page of a request's steps, and the journal on the recipient's side. */
export type RequestActivity = Schemas["RequestActivity"];

/** The answer of sharing a request's brief. */
export type BriefShare = Schemas["BriefShare"];

/** The answer of sharing an invocation's request briefs. */
export type InvocationBriefShare = Schemas["InvocationBriefShare"];

/** Reading a page of a request's steps. */
export interface ActivityOptions extends RequestControl {
  /** The last step `seq` already read; 0 by default. */
  after?: number | undefined;
  /** Steps in the page, 1 to 1,000. Default 1,000. */
  limit?: number | undefined;
}

/** Following a request's activity. */
export interface ActivityFollowOptions {
  signal?: AbortSignal | undefined;
  /** Time between two reads, at least 1,000 ms. Default 1,000 ms. */
  intervalMs?: number | undefined;
  /** Each read's timeout. */
  timeoutMs?: number | undefined;
}

/** The request states after which nothing more happens. */
export const FINAL_REQUEST_STATES: readonly string[] = ["REPLIED", "DECLINED", "EXPIRED", "CANCELED", "FAILED"];
