/** @jest-environment node */
import { collectClientContext } from "../browser";

jest.mock("@thumbmarkjs/thumbmarkjs", () => ({
  Thumbmark: jest.fn().mockImplementation((options) => ({
    get: () => {
      // The library must not talk to anyone but the caller.
      expect(options).toMatchObject({ logging: false, collect_beacon: false });
      return Promise.resolve({ thumbmark: "tm_hash" });
    },
  })),
}));

describe("collectClientContext", () => {
  it("returns the fingerprint and the time zone as JSON", async () => {
    const context = JSON.parse(await collectClientContext());
    expect(context.device_id).toBe("tm_hash");
    expect(typeof context.timezone).toBe("string");
  });

  it("uses a device id it is given instead of fingerprinting", async () => {
    const context = JSON.parse(
      await collectClientContext({ deviceId: "app_1" }),
    );
    expect(context.device_id).toBe("app_1");
  });
});
