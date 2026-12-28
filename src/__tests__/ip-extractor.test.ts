import { IPExtractor } from "../ip-extractor";

const spoofed = "198.51.100.7";
const client = "203.0.113.42";
const proxy = "192.0.2.10";

function req(headers: Record<string, string>, remoteAddress = proxy) {
  return { headers, socket: { remoteAddress } };
}

describe("IPExtractor", () => {
  it("ignores a forged X-Forwarded-For by default and uses the socket", () => {
    const request = req({ "x-forwarded-for": `${spoofed}, ${client}` });
    expect(IPExtractor.extract(request)).toBe(proxy);
  });

  it("ignores forwarding headers by default", () => {
    const request = req({
      "cf-connecting-ip": spoofed,
      "x-real-ip": spoofed,
      "true-client-ip": spoofed,
    });
    expect(IPExtractor.extract(request)).toBe(proxy);
  });

  it("reads the cloudflare header only when asked", () => {
    const request = req({
      "x-forwarded-for": spoofed,
      "cf-connecting-ip": client,
    });
    expect(IPExtractor.extract(request, "cloudflare")).toBe(client);
  });

  it("reads x-real-ip for vercel and fly-client-ip for fly", () => {
    expect(IPExtractor.extract(req({ "x-real-ip": client }), "vercel")).toBe(
      client,
    );
    expect(IPExtractor.extract(req({ "fly-client-ip": client }), "fly")).toBe(
      client,
    );
  });

  it("reads a named header", () => {
    const request = req({ "x-my-ip": client });
    expect(IPExtractor.extract(request, { header: "X-My-IP" })).toBe(client);
  });

  it("returns undefined for a named header holding a non-IP value", () => {
    const request = req({ "cf-connecting-ip": "not-an-ip" });
    expect(IPExtractor.extract(request, "cloudflare")).toBeUndefined();
  });

  it("takes entries from the right with trustedProxies", () => {
    const request = req({
      "x-forwarded-for": `${spoofed}, ${client}, 192.0.2.20`,
    });
    expect(IPExtractor.extract(request, { trustedProxies: 1 })).toBe(
      "192.0.2.20",
    );
    expect(IPExtractor.extract(request, { trustedProxies: 2 })).toBe(client);
  });

  it("never reads the first entry when trustedProxies exceeds the chain", () => {
    const request = req({ "x-forwarded-for": spoofed });
    expect(IPExtractor.extract(request, { trustedProxies: 2 })).toBeUndefined();
  });

  it("reads Fetch API headers", () => {
    const request = {
      headers: new Headers({ "cf-connecting-ip": client }),
    };
    expect(IPExtractor.extract(request, "cloudflare")).toBe(client);
  });
});
