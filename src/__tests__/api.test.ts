import Api from "../api";

const api = new Api({ "X-API-KEY": "key" }, "https://api.test/v1");
const realFetch = global.fetch;

afterEach(() => {
  global.fetch = realFetch;
});

// An outage must not block logins, so post() resolves with an "unavailable"
// result instead of rejecting.
describe("Api.post when LoginLlama cannot answer", () => {
  it("fails open on a network error", async () => {
    global.fetch = jest.fn().mockRejectedValue(new TypeError("fetch failed"));

    await expect(api.post("/login/check")).resolves.toMatchObject({
      status: "unavailable",
      risk_score: 0,
      codes: [],
    });
  });

  it("fails open on a 5xx without a JSON body", async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(new Response("Bad Gateway", { status: 502 }));

    await expect(api.post("/login/check")).resolves.toMatchObject({
      status: "unavailable",
      risk_score: 0,
    });
  });

  it("gives up after a timeout", async () => {
    global.fetch = jest.fn(
      (_url: string, init: RequestInit) =>
        new Promise((_resolve, reject) => {
          init.signal!.addEventListener("abort", () =>
            reject(init.signal!.reason),
          );
        }),
    ) as unknown as typeof fetch;

    await expect(api.post("/login/check")).resolves.toMatchObject({
      status: "unavailable",
    });
  });
});

it("fails closed when configured to, on the same outage", async () => {
  const closedApi = new Api(
    { "X-API-KEY": "key" },
    "https://api.test/v1",
    "closed",
  );
  global.fetch = jest.fn().mockRejectedValue(new TypeError("fetch failed"));

  await expect(closedApi.post("/login/check")).resolves.toMatchObject({
    status: "unavailable",
    risk_score: 10,
    recommended_action: "deny",
  });
});

it("still returns the API's own error body", async () => {
  global.fetch = jest.fn().mockResolvedValue(
    new Response(
      JSON.stringify({
        errors: [{ code: "quota_exceeded", title: "Quota" }],
      }),
      { status: 402 },
    ),
  );

  await expect(api.post("/login/check")).resolves.toMatchObject({
    status: "error",
    error: "quota_exceeded",
  });
});

describe("recommended_action", () => {
  const answer = (attributes: Record<string, unknown>) =>
    jest.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          data: {
            type: "login_check",
            attributes: {
              status: "pass",
              risk_score: 2,
              risk_codes: [],
              unrecognized_device: false,
              authentication_outcome: "success",
              message: "ok",
              ...attributes,
            },
          },
          meta: { environment: "production", email_sent: false },
        }),
        { status: 200 },
      ),
    );

  it("passes on the API's action", async () => {
    global.fetch = answer({ recommended_action: "step_up", risk_score: 6 });
    await expect(api.post("/login/check")).resolves.toMatchObject({
      recommended_action: "step_up",
    });
  });

  it("works it out from the score when the API is older", async () => {
    global.fetch = answer({ risk_score: 8 });
    await expect(api.post("/login/check")).resolves.toMatchObject({
      recommended_action: "deny",
    });
  });

  it("allows when LoginLlama cannot be reached", async () => {
    global.fetch = jest.fn().mockRejectedValue(new TypeError("fetch failed"));
    await expect(api.post("/login/check")).resolves.toMatchObject({
      recommended_action: "allow",
    });
  });
});

describe("Api.get", () => {
  it("returns the JSON body when the response is ok", async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(new Response(JSON.stringify({ a: 1 })));

    await expect(api.get("/thing")).resolves.toEqual({ a: 1 });
    expect(global.fetch).toHaveBeenCalledWith(
      "https://api.test/v1/thing",
      expect.objectContaining({ method: "GET" }),
    );
  });

  it("throws '<status>: <statusText>' when the response is not ok", async () => {
    global.fetch = jest
      .fn()
      .mockResolvedValue(
        new Response("", { status: 404, statusText: "Not Found" }),
      );

    await expect(api.get("/thing")).rejects.toThrow("404: Not Found");
  });
});
