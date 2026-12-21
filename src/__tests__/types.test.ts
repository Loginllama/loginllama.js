import { actionForScore, transformApiResponse } from "../types";
import type { JsonApiResponse } from "../types";

describe("actionForScore", () => {
  it.each([
    [0, "allow"],
    [5, "allow"],
    [6, "step_up"],
    [7, "step_up"],
    [8, "deny"],
    [10, "deny"],
  ])("maps score %i to %s", (score, action) => {
    expect(actionForScore(score)).toBe(action);
  });
});

describe("transformApiResponse", () => {
  const withAttributes = (
    attributes: Record<string, unknown>,
  ): JsonApiResponse => ({
    data: {
      type: "login_check",
      attributes: {
        status: "pass",
        risk_score: 2,
        risk_codes: ["login_valid"],
        unrecognized_device: false,
        authentication_outcome: "success",
        message: "ok",
        ...attributes,
      },
    } as JsonApiResponse["data"],
    meta: { environment: "staging", email_sent: true },
  });

  it("falls back to the score when the API omits recommended_action", () => {
    expect(
      transformApiResponse(withAttributes({ risk_score: 7 })),
    ).toMatchObject({ recommended_action: "step_up" });
  });

  it("keeps the API's recommended_action when present", () => {
    expect(
      transformApiResponse(
        withAttributes({ risk_score: 9, recommended_action: "allow" }),
      ),
    ).toMatchObject({ recommended_action: "allow" });
  });

  it("flattens a passing response", () => {
    expect(transformApiResponse(withAttributes({}))).toMatchObject({
      status: "success",
      codes: ["login_valid"],
      environment: "staging",
      email_sent: true,
    });
  });

  it("reports a failing status as an error", () => {
    expect(
      transformApiResponse(withAttributes({ status: "fail" })).status,
    ).toBe("error");
  });

  it("returns the first API error, preferring detail over title", () => {
    expect(
      transformApiResponse({
        errors: [
          { status: "401", code: "bad_key", title: "Title", detail: "Detail" },
        ],
        meta: { environment: "production", email_sent: false },
      }),
    ).toEqual({
      status: "error",
      message: "Detail",
      codes: [],
      risk_score: 0,
      environment: "production",
      error: "bad_key",
    });
  });

  it("uses the title, then 'Unknown error', when detail is empty", () => {
    const error = { status: "400", code: "c", title: "Title", detail: "" };
    expect(transformApiResponse({ errors: [error] })).toMatchObject({
      message: "Title",
      environment: "unknown",
    });
    expect(
      transformApiResponse({ errors: [{ ...error, title: "" }] }).message,
    ).toBe("Unknown error");
  });

  it("flags an unexpected response format", () => {
    expect(transformApiResponse({})).toEqual({
      status: "error",
      message: "Unexpected API response format",
      codes: [],
      risk_score: 0,
      environment: "unknown",
      error: "invalid_response",
    });
  });
});
