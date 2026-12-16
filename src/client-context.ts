import crypto from "crypto";

/** The header the browser helper's value travels in. */
export const CLIENT_CONTEXT_HEADER = "x-loginllama-client";

/** What the browser can tell LoginLlama that the server can't. */
export interface ClientContext {
  /** A browser fingerprint or app install id. */
  device_id?: string;
  /** The browser's IANA time zone, e.g. "Europe/London". */
  timezone?: string;
}

const isTimeZone = (value: string) => {
  try {
    new Intl.DateTimeFormat("en-GB", { timeZone: value });
    return true;
  } catch {
    return false;
  }
};

/**
 * Read what `collectClientContext()` produced in the browser. It arrives from
 * the user's browser, so anything malformed is dropped rather than sent: the
 * API refuses a bad time zone, and a refused check would block the login.
 */
export function parseClientContext(value: unknown): ClientContext {
  let raw: unknown = value;
  if (typeof value === "string") {
    try {
      raw = JSON.parse(value);
    } catch {
      return {};
    }
  }
  if (!raw || typeof raw !== "object") return {};

  const { device_id, timezone } = raw as Record<string, unknown>;
  const context: ClientContext = {};
  if (typeof device_id === "string" && device_id && device_id.length <= 128) {
    context.device_id = device_id;
  }
  if (
    typeof timezone === "string" &&
    timezone.length <= 64 &&
    isTimeZone(timezone)
  ) {
    context.timezone = timezone;
  }
  return context;
}

/** The client context header from a Fetch or Express request, parsed. */
export function readClientContext(request: any): ClientContext {
  if (!request?.headers) return {};
  const value = request.headers.get
    ? request.headers.get(CLIENT_CONTEXT_HEADER)
    : request.headers[CLIENT_CONTEXT_HEADER];
  return parseClientContext(Array.isArray(value) ? value[0] : value);
}

/**
 * SHA-256 of the session id. LoginLlama only needs to tell sessions apart, so
 * a live session token never leaves your server.
 */
export function hashSessionId(sessionId: string): string {
  return crypto.createHash("sha256").update(sessionId).digest("hex");
}
