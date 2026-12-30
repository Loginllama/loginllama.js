import {
  LoginLlama,
  LoginCheckStatus,
  verifyWebhookSignature,
} from "../loginllama";
import { ContextDetector } from "../context-detector";
import type { Request } from "express";
import crypto from "crypto";

jest.mock("./../api", () => {
  return {
    __esModule: true,
    default: jest.fn().mockImplementation(() => {
      return {
        // Mock the post method to return already-transformed responses
        // (since the real API class transforms JSON:API internally)
        post: jest.fn((_endpoint: string, data: any) => {
          if (data.identity_key === "validUser") {
            return Promise.resolve({
              status: "success",
              message: "Login check passed",
              codes: [LoginCheckStatus.VALID],
              risk_score: 2,
              environment: "staging",
              unrecognized_device: false,
              email_sent: false,
            });
          } else {
            return Promise.resolve({
              status: "error",
              message: "Login check failed",
              codes: [LoginCheckStatus.IP_ADDRESS_SUSPICIOUS],
              risk_score: 9,
              environment: "production",
              unrecognized_device: true,
              email_sent: true,
            });
          }
        }),
      };
    }),
  };
});

const mockRequest = (ip: string, userAgent: string): Partial<Request> => {
  return {
    ip: ip,
    headers: {
      "user-agent": userAgent,
    } as any,
  } as Partial<Request>;
};

// The body of the most recent post() to the mocked Api.
const lastPost = () => {
  const Api = jest.requireMock("./../api").default as jest.Mock;
  const post = Api.mock.results[Api.mock.results.length - 1].value
    .post as jest.Mock;
  return post.mock.calls[post.mock.calls.length - 1][1];
};

describe("LoginLlama", () => {
  let loginLlama: LoginLlama;

  beforeEach(() => {
    loginLlama = new LoginLlama({ apiKey: "mockToken" });
  });

  it("should check valid login with explicit parameters", async () => {
    const result = await loginLlama.check("validUser", {
      ipAddress: "192.168.1.1",
      userAgent: "Mozilla/5.0",
    });

    expect(result.status).toBe("success");
    expect(result.message).toBe("Login check passed");
    expect(result.codes).toContain(LoginCheckStatus.VALID);
    expect(result.risk_score).toBe(2);
    expect(result.environment).toBe("staging");
    expect(result.unrecognized_device).toBe(false);
  });

  it("sends privileged for an admin account", async () => {
    await loginLlama.check("validUser", {
      ipAddress: "192.168.1.1",
      userAgent: "Mozilla/5.0",
      privileged: true,
    });

    const [, body] = (loginLlama as any).api.post.mock.calls[0];
    expect(body.privileged).toBe(true);
  });

  it("should return error status for suspicious login", async () => {
    const result = await loginLlama.check("invalidUser", {
      ipAddress: "192.168.1.1",
      userAgent: "Mozilla/5.0",
    });

    expect(result.status).toBe("error");
    expect(result.message).toBe("Login check failed");
    expect(result.risk_score).toBe(9);
    expect(result.environment).toBe("production");
    expect(result.codes).toContain(LoginCheckStatus.IP_ADDRESS_SUSPICIOUS);
    expect(result.unrecognized_device).toBe(true);
  });

  it("should throw error if IP address cannot be detected", async () => {
    await expect(
      loginLlama.check("validUser", {
        userAgent: "Mozilla/5.0",
      }),
    ).rejects.toThrow("IP address could not be detected");
  });

  it("should throw error if User-Agent cannot be detected", async () => {
    await expect(
      loginLlama.check("validUser", {
        ipAddress: "192.168.1.1",
      }),
    ).rejects.toThrow("User-Agent could not be detected");
  });

  it("should throw error if identity_key is missing", async () => {
    await expect(
      loginLlama.check("", {
        ipAddress: "192.168.1.1",
        userAgent: "Mozilla/5.0",
      }),
    ).rejects.toThrow("identityKey is required");
  });

  it("should extract ip_address and user_agent from request object", async () => {
    const req = mockRequest("192.168.1.1", "Mozilla/5.0");

    const result = await loginLlama.check("validUser", {
      request: req as Request,
    });

    expect(result.status).toBe("success");
    expect(result.message).toBe("Login check passed");
    expect(result.codes).toContain(LoginCheckStatus.VALID);
  });

  it("reads the IP and User-Agent from a Fetch API request", async () => {
    // Next.js route handlers, Auth.js and Hono all pass a Fetch Request,
    // whose headers are read with .get(), not by property.
    const req = new Request("https://app.example/login", {
      headers: {
        "x-forwarded-for": "203.0.113.42",
        "user-agent": "Mozilla/5.0",
      },
    });

    const llama = new LoginLlama({
      apiKey: "mockToken",
      ipSource: { trustedProxies: 1 },
    });
    const result = await llama.check("validUser", { request: req });

    expect(result.status).toBe("success");
  });

  it("sends a hashed session id and the browser's client context", async () => {
    const req = new Request("https://app.example/login", {
      headers: {
        "x-forwarded-for": "203.0.113.42",
        "user-agent": "Mozilla/5.0",
        "x-loginllama-client":
          '{"device_id":"tm_abc","timezone":"Europe/London"}',
      },
    });

    const llama = new LoginLlama({
      apiKey: "mockToken",
      ipSource: { trustedProxies: 1 },
    });
    await llama.check("validUser", { request: req, sessionId: "sess_1" });

    expect(lastPost()).toMatchObject({
      session_id: crypto.createHash("sha256").update("sess_1").digest("hex"),
      device_id: "tm_abc",
      timezone: "Europe/London",
    });
  });

  it("prefers a client context passed in over the header", async () => {
    await loginLlama.check("validUser", {
      ipAddress: "203.0.113.42",
      userAgent: "Mozilla/5.0",
      clientContext: '{"timezone":"America/New_York"}',
      deviceId: "explicit",
    });

    expect(lastPost()).toMatchObject({
      device_id: "explicit",
      timezone: "America/New_York",
    });
  });

  describe("verifyWebhookSignature", () => {
    const payload = JSON.stringify({ event: "login.checked" });
    const secret = "super-secret";
    const now = 1_800_000_000;
    const sign = (timestamp: string, body = payload) =>
      crypto
        .createHmac("sha256", secret)
        .update(`${timestamp}.${body}`)
        .digest("hex");

    it("accepts a fresh delivery signed over the timestamp and body", () => {
      const timestamp = String(now - 10);
      expect(
        verifyWebhookSignature(payload, sign(timestamp), secret, timestamp, {
          now,
        }),
      ).toBe(true);
    });

    it("refuses a delivery replayed after five minutes", () => {
      const timestamp = String(now - 301);
      expect(
        verifyWebhookSignature(payload, sign(timestamp), secret, timestamp, {
          now,
        }),
      ).toBe(false);
    });

    it("refuses a changed body, a wrong secret or a missing timestamp", () => {
      const timestamp = String(now);
      expect(
        verifyWebhookSignature("{}", sign(timestamp), secret, timestamp, {
          now,
        }),
      ).toBe(false);
      expect(
        verifyWebhookSignature(payload, sign(timestamp), "wrong", timestamp, {
          now,
        }),
      ).toBe(false);
      expect(
        verifyWebhookSignature(payload, sign(timestamp), secret, undefined, {
          now,
        }),
      ).toBe(false);
    });
  });
});

describe("LoginLlama outcome reporting", () => {
  let llama: LoginLlama;
  beforeEach(() => {
    llama = new LoginLlama({ apiKey: "mockToken" });
  });
  const client = { ipAddress: "1.2.3.4", userAgent: "Mozilla/5.0" };

  it("reportSuccess sends a success outcome", async () => {
    await llama.reportSuccess("validUser", client);
    expect(lastPost()).toMatchObject({
      identity_key: "validUser",
      authentication_outcome: "success",
    });
  });

  it("reportFailure sends a failed outcome", async () => {
    await llama.reportFailure("validUser", client);
    expect(lastPost()).toMatchObject({ authentication_outcome: "failed" });
  });
});

describe("LoginLlama middleware", () => {
  it.each(["user-agent", "User-Agent"])(
    "stores %s from Fetch Headers for a later check",
    async (name) => {
      const llama = new LoginLlama({ apiKey: "mockToken" });
      const headers = new Headers({ [name]: "Fetch/1.0" });

      llama.middleware()({ ip: "9.9.9.9", headers }, null, jest.fn());

      expect(ContextDetector.getContext()?.userAgent).toBe("Fetch/1.0");
      await llama.check("validUser");
      expect(lastPost().user_agent).toBe("Fetch/1.0");
    },
  );

  it("stores the request for a later check and calls next", async () => {
    const llama = new LoginLlama({ apiKey: "mockToken" });
    const next = jest.fn();

    llama.middleware()(
      { ip: "9.9.9.9", headers: { "user-agent": "Stored/1.0" } },
      {},
      next,
    );
    expect(next).toHaveBeenCalledTimes(1);

    await llama.check("validUser");
    expect(lastPost()).toMatchObject({
      ip_address: "9.9.9.9",
      user_agent: "Stored/1.0",
    });
  });
});

describe("LoginLlama ipSource", () => {
  it("scores the socket address, not a forged X-Forwarded-For", async () => {
    const llama = new LoginLlama({ apiKey: "k" });
    const req = {
      headers: { "x-forwarded-for": "198.51.100.7", "user-agent": "UA" },
      socket: { remoteAddress: "192.0.2.10" },
    };

    await llama.check("validUser", { request: req });

    expect(lastPost().ip_address).toBe("192.0.2.10");
  });

  it("passes ipSource through the constructor", async () => {
    const llama = new LoginLlama({ apiKey: "k", ipSource: "cloudflare" });
    const req = {
      headers: {
        "x-forwarded-for": "198.51.100.7",
        "cf-connecting-ip": "203.0.113.42",
        "user-agent": "UA",
      },
    };

    await llama.check("validUser", { request: req });

    expect(lastPost().ip_address).toBe("203.0.113.42");
  });
});
