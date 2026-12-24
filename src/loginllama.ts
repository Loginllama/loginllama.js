import Api from "./api";
import crypto from "crypto";
import { ContextDetector } from "./context-detector";
import { IPExtractor, IpSource } from "./ip-extractor";
import {
  ClientContext,
  hashSessionId,
  parseClientContext,
  readClientContext,
} from "./client-context";
import {
  AuthenticationOutcome,
  CheckOptions,
  LoginCheckResponse,
  LoginCheckStatus,
  RecommendedAction,
} from "./types";

const API_ENDPOINT =
  process.env["LOGINLLAMA_API_BASE_URL"] || "https://loginllama.app/api/v1";

// Re-export types for convenience
export {
  AuthenticationOutcome,
  CheckOptions,
  ClientContext,
  LoginCheckResponse,
  LoginCheckStatus,
  RecommendedAction,
  IpSource,
};

/** How old a webhook's timestamp may be before it is refused, in seconds. */
export const WEBHOOK_TOLERANCE_SECONDS = 300;

/**
 * Verify a webhook from LoginLlama.
 *
 * The signature is HMAC-SHA256 of `<timestamp>.<raw body>`, from the
 * `X-LoginLlama-Signature` and `X-LoginLlama-Timestamp` headers. A delivery
 * more than five minutes old is refused, so a captured one can't be replayed.
 *
 * @param payload - The raw request body, exactly as received
 * @param signature - X-LoginLlama-Signature header value
 * @param secret - Webhook secret from the LoginLlama dashboard
 * @param timestamp - X-LoginLlama-Timestamp header value (Unix seconds)
 * @returns true if the signature matches and the timestamp is fresh
 */
export function verifyWebhookSignature(
  payload: string | Buffer,
  signature: string | undefined,
  secret: string,
  timestamp: string | undefined,
  {
    toleranceSeconds = WEBHOOK_TOLERANCE_SECONDS,
    now = Math.floor(Date.now() / 1000),
  }: { toleranceSeconds?: number; now?: number } = {},
): boolean {
  if (!signature || !secret || !timestamp || !/^\d+$/.test(timestamp)) {
    return false;
  }
  if (Math.abs(now - Number(timestamp)) > toleranceSeconds) {
    return false;
  }

  const expectedSignature = crypto
    .createHmac("sha256", secret)
    .update(`${timestamp}.`)
    .update(payload)
    .digest("hex");

  // Use constant-time comparison to avoid timing attacks
  const safeSignature = Buffer.from(signature, "hex");
  const safeExpected = Buffer.from(expectedSignature, "hex");

  if (safeSignature.length !== safeExpected.length) {
    return false;
  }

  return crypto.timingSafeEqual(safeSignature, safeExpected);
}

/**
 * LoginLlama client for detecting suspicious login attempts
 */
export class LoginLlama {
  private api: Api;
  private token: string;
  private ipSource?: IpSource;

  /**
   * Create a new LoginLlama client
   *
   * @param apiKey - API key (defaults to LOGINLLAMA_API_KEY env var)
   * @param baseUrl - Base URL for API (defaults to https://loginllama.app/api/v1)
   * @param ipSource - Where the visitor IP comes from: "socket" (default),
   *   "cloudflare", "vercel", "fly", { header } or { trustedProxies }
   */
  constructor({
    apiKey,
    baseUrl,
    ipSource,
    onUnavailable,
  }: {
    apiKey?: string;
    baseUrl?: string;
    ipSource?: IpSource;
    /**
     * What a check() resolves to when LoginLlama can't be reached (timeout,
     * DNS, connection refused, 5xx).
     * - 'open' (default): risk_score 0, so the login goes ahead. An outage
     *   on our end never locks your users out.
     * - 'closed': risk_score 10 (max), so a typical `risk_score > 5` check
     *   blocks the login instead. Pick this only if a false block is safer
     *   for you than a false pass — status is 'unavailable' either way, so
     *   you can also branch on that directly instead of using this flag.
     */
    onUnavailable?: "open" | "closed";
  } = {}) {
    this.ipSource = ipSource;
    this.token = apiKey || String(process.env["LOGINLLAMA_API_KEY"] || "");
    this.api = new Api(
      {
        "X-API-KEY": this.token,
      },
      baseUrl || API_ENDPOINT,
      onUnavailable,
    );
  }

  /**
   * Check a login attempt for suspicious activity
   *
   * IP address and User-Agent are automatically detected from:
   * 1. Explicit overrides in options
   * 2. Explicit request object in options
   * 3. Async context (if middleware is used)
   *
   * @param identityKey - User identifier (email, username, user ID, etc.)
   * @param options - Optional overrides and additional context
   * @returns Promise resolving to login check result
   *
   * @example
   * // Auto-detect from middleware context
   * app.use(loginllama.middleware());
   * app.post('/login', async (req, res) => {
   *   const result = await loginllama.check('user@example.com');
   *   if (result.risk_score > 5) {
   *     return res.status(403).json({ error: 'Suspicious login' });
   *   }
   * });
   *
   * @example
   * // Explicit request passing
   * app.post('/login', async (req, res) => {
   *   const result = await loginllama.check('user@example.com', { request: req });
   * });
   *
   * @example
   * // Manual override
   * const result = await loginllama.check('user@example.com', {
   *   ipAddress: '1.2.3.4',
   *   userAgent: 'Custom/1.0',
   *   emailAddress: 'user@example.com'
   * });
   */
  public async check(
    identityKey: string,
    options: CheckOptions = {},
  ): Promise<LoginCheckResponse> {
    if (!identityKey) {
      throw new Error("identityKey is required");
    }

    // Extract IP and User-Agent with priority fallback
    let ipAddress: string | undefined;
    let userAgent: string | undefined;

    // Priority 1: Explicit overrides
    if (options.ipAddress) {
      ipAddress = options.ipAddress;
    }
    if (options.userAgent) {
      userAgent = options.userAgent;
    }

    // Priority 2: Extract from explicit request
    if (options.request && (!ipAddress || !userAgent)) {
      if (!ipAddress) {
        ipAddress = IPExtractor.extract(options.request, this.ipSource);
      }
      if (!userAgent) {
        userAgent = this.extractUserAgent(options.request);
      }
    }

    // Priority 3: Check async context (from middleware)
    if (!ipAddress || !userAgent) {
      const context = ContextDetector.getContext();
      if (context) {
        if (!ipAddress) ipAddress = context.ipAddress;
        if (!userAgent) userAgent = context.userAgent;
      }
    }

    // Validation
    if (!ipAddress) {
      throw new Error(
        "IP address could not be detected. Pass { ipAddress } or { request } explicitly, or use the middleware() function.",
      );
    }
    if (!userAgent) {
      throw new Error(
        "User-Agent could not be detected. Pass { userAgent } or { request } explicitly, or use the middleware() function.",
      );
    }

    // The browser's half: a value passed in wins over the request header.
    const fromRequest: ClientContext = options.request
      ? readClientContext(options.request)
      : readClientContext(ContextDetector.getContext()?.rawRequest);
    const passedIn = parseClientContext(options.clientContext);
    const explicit = parseClientContext({
      device_id: options.deviceId,
      timezone: options.timezone,
    });
    const client = { ...fromRequest, ...passedIn, ...explicit };

    // Make API call
    return this.api.post("/login/check", {
      ip_address: ipAddress,
      user_agent: userAgent,
      identity_key: identityKey,
      email_address: options.emailAddress,
      geo_country: options.geoCountry,
      geo_city: options.geoCity,
      user_time_of_day: options.userTimeOfDay,
      authentication_outcome: options.authenticationOutcome,
      privileged: options.privileged,
      session_id: options.sessionId
        ? hashSessionId(options.sessionId)
        : undefined,
      device_id: client.device_id,
      timezone: client.timezone,
    });
  }

  /**
   * Report a successful authentication
   *
   * Use this after the user has successfully authenticated with your system.
   * This is a convenience method equivalent to:
   * `check(identityKey, { ...options, authenticationOutcome: 'success' })`
   *
   * @param identityKey - User identifier (email, username, user ID, etc.)
   * @param options - Optional overrides and additional context
   * @returns Promise resolving to login check result
   *
   * @example
   * // After successful login
   * const authResult = await authenticate(email, password);
   * if (authResult.success) {
   *   await loginllama.reportSuccess(user.id, { request: req });
   * }
   */
  public async reportSuccess(
    identityKey: string,
    options: Omit<CheckOptions, "authenticationOutcome"> = {},
  ): Promise<LoginCheckResponse> {
    return this.check(identityKey, {
      ...options,
      authenticationOutcome: "success",
    });
  }

  /**
   * Report a failed authentication attempt
   *
   * Use this when the user's credentials are invalid (wrong password, MFA failed, etc.).
   * This helps LoginLlama detect brute force and credential stuffing attacks.
   *
   * @param identityKey - User identifier (email, username, user ID, etc.)
   * @param options - Optional overrides and additional context
   * @returns Promise resolving to login check result
   *
   * @example
   * // After failed login
   * const authResult = await authenticate(email, password);
   * if (!authResult.success) {
   *   await loginllama.reportFailure(email, { request: req });
   * }
   */
  public async reportFailure(
    identityKey: string,
    options: Omit<CheckOptions, "authenticationOutcome"> = {},
  ): Promise<LoginCheckResponse> {
    return this.check(identityKey, {
      ...options,
      authenticationOutcome: "failed",
    });
  }

  /**
   * Create middleware for Express/Next.js to auto-capture request context
   *
   * This middleware stores request information in AsyncLocalStorage,
   * allowing check() to automatically access IP and User-Agent.
   *
   * @returns Middleware function
   *
   * @example
   * // Express
   * const loginllama = new LoginLlama();
   * app.use(loginllama.middleware());
   *
   * app.post('/login', async (req, res) => {
   *   const result = await loginllama.check(req.body.email);
   *   // IP and User-Agent automatically detected
   * });
   *
   * @example
   * // Next.js App Router (middleware.ts)
   * import { LoginLlama } from 'loginllama';
   * import { NextResponse } from 'next/server';
   *
   * const loginllama = new LoginLlama();
   *
   * export function middleware(request: NextRequest) {
   *   loginllama.middleware()(request, null, () => {});
   *   return NextResponse.next();
   * }
   */
  public middleware() {
    return (req: any, _res: any, next: any) => {
      ContextDetector.setContext(req, this.ipSource);
      if (next) next();
    };
  }

  /**
   * Extract User-Agent from request
   * @private
   */
  private extractUserAgent(request: any): string | undefined {
    if (!request) return undefined;

    // Fetch API (Next.js, Auth.js, Hono): req.headers.get(). Checked first,
    // since Headers also passes the Express check below.
    if (request?.headers?.get) {
      return request.headers.get("user-agent") || undefined;
    }

    // Express: req.headers
    if (request?.headers) {
      const value =
        request.headers["user-agent"] || request.headers["User-Agent"];
      return typeof value === "string" ? value : value?.[0];
    }

    return undefined;
  }
}
