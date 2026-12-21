import { ContextDetector } from "../context-detector";

describe("ContextDetector", () => {
  it("captures an Express-like request", () => {
    ContextDetector.setContext({
      ip: "1.1.1.1",
      headers: { "user-agent": "Express/1.0" },
      app: { _router: {} },
    });

    expect(ContextDetector.getContext()).toMatchObject({
      ipAddress: "1.1.1.1",
      userAgent: "Express/1.0",
      framework: "express",
    });
  });

  it("captures a Next-like request", () => {
    ContextDetector.setContext({
      ip: "2.2.2.2",
      headers: { "user-agent": "Next/1.0" },
      nextUrl: new URL("https://example.test/login"),
    });

    expect(ContextDetector.getContext()).toMatchObject({
      ipAddress: "2.2.2.2",
      userAgent: "Next/1.0",
      framework: "nextjs",
    });
  });

  it("reports an unknown framework for any other request", () => {
    ContextDetector.setContext({
      ip: "3.3.3.3",
      headers: { "user-agent": "Other/1.0" },
    });

    expect(ContextDetector.getContext()?.framework).toBe("unknown");
  });
});
