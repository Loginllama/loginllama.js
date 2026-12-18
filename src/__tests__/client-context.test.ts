import { parseClientContext, readClientContext } from "../client-context";

describe("parseClientContext", () => {
  it("reads the JSON the browser helper sends", () => {
    expect(
      parseClientContext('{"device_id":"tm_abc","timezone":"Europe/London"}'),
    ).toEqual({ device_id: "tm_abc", timezone: "Europe/London" });
  });

  it("drops a time zone the API would refuse, instead of failing the check", () => {
    expect(
      parseClientContext('{"device_id":"tm_abc","timezone":"Not/AZone"}'),
    ).toEqual({ device_id: "tm_abc" });
  });

  it("drops a device id that is too long or not a string", () => {
    expect(parseClientContext({ device_id: "x".repeat(129) })).toEqual({});
    expect(parseClientContext({ device_id: 42 })).toEqual({});
  });

  it("ignores anything that is not JSON, since the browser controls it", () => {
    expect(parseClientContext("not json")).toEqual({});
    expect(parseClientContext(undefined)).toEqual({});
  });
});

describe("readClientContext", () => {
  it("reads the X-LoginLlama-Client header from a Fetch request", () => {
    const req = new Request("https://app.example/login", {
      headers: { "x-loginllama-client": '{"timezone":"Asia/Singapore"}' },
    });
    expect(readClientContext(req)).toEqual({ timezone: "Asia/Singapore" });
  });

  it("reads it from an Express request", () => {
    const req = {
      headers: { "x-loginllama-client": '{"device_id":"tm_1"}' },
    };
    expect(readClientContext(req)).toEqual({ device_id: "tm_1" });
  });
});
