import {
  JsonApiResponse,
  LoginCheckResponse,
  transformApiResponse,
} from "./types";

// Long enough for a normal check, short enough not to hold up a login.
const TIMEOUT_MS = 2000;

export default class Api {
  headers: Headers;
  baseUrl: string;
  private onUnavailable: "open" | "closed";

  // onUnavailable defaults to "open": most teams would rather let a login
  // through during a LoginLlama outage than lock everyone out over it. Pass
  // "closed" if a blocked login matters more to you than an available one.
  constructor(
    defaultHeaders: { [key: string]: string },
    url: string,
    onUnavailable: "open" | "closed" = "open",
  ) {
    this.headers = new Headers({
      "X-LOGINLLAMA-SOURCE": "node-sdk",
      "X-LOGINLLAMA-VERSION": "2",
      "Content-Type": "application/json",
      ...defaultHeaders,
    });
    this.baseUrl = url;
    this.onUnavailable = onUnavailable;
  }

  private unavailable(message: string): LoginCheckResponse {
    const failingClosed = this.onUnavailable === "closed";
    return {
      status: "unavailable",
      message,
      codes: [],
      // 0 lets the login through on the usual risk_score > 5 check; 10
      // (max) makes a "closed" integration block it the same way.
      risk_score: failingClosed ? 10 : 0,
      recommended_action: failingClosed ? "deny" : "allow",
      environment: "unknown",
    };
  }

  public async get(url: string): Promise<unknown> {
    const response = await fetch(`${this.baseUrl}${url}`, {
      method: "GET",
      headers: this.headers,
    });
    if (!response.ok) {
      throw new Error(`${response.status}: ${response.statusText}`);
    }
    return response.json();
  }

  // What a connection failure or timeout resolves to is controlled by
  // onUnavailable (see the constructor); it never rejects, so an outage
  // can't throw an unhandled error into a login flow either way.
  public async post(url: string, params = {}): Promise<LoginCheckResponse> {
    let response: Response;
    let json: JsonApiResponse;
    try {
      response = await fetch(`${this.baseUrl}${url}`, {
        method: "POST",
        body: JSON.stringify(params),
        headers: this.headers,
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      json = (await response.json()) as JsonApiResponse;
    } catch (error) {
      return this.unavailable(
        error instanceof Error ? error.message : String(error),
      );
    }

    // An error body from the API is a real answer, such as a bad key or an
    // exhausted quota. Anything else that is not OK is an outage.
    if (!response.ok && !json.errors) {
      return this.unavailable(`${response.status}: ${response.statusText}`);
    }

    // Transform JSON:API format to the documented flat format
    return transformApiResponse(json);
  }
}
