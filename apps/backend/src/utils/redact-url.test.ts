import { describe, expect, it } from "vitest";

import { redactUrlsInText, toLoggableUrl } from "./redact-url";

describe("toLoggableUrl", () => {
  it("keeps only origin and path", () => {
    expect(
      toLoggableUrl("https://user:pw@mcp.example.com:8443/mcp?api_key=K#frag"),
    ).toBe("https://mcp.example.com:8443/mcp");
    expect(toLoggableUrl(new URL("http://a.example/"))).toBe(
      "http://a.example/",
    );
  });

  it("does not echo a value that is not a URL", () => {
    expect(toLoggableUrl("not a url api_key=K")).toBe("<invalid url>");
  });
});

describe("redactUrlsInText", () => {
  it("drops query, fragment and userinfo from every URL in the text", () => {
    const out = redactUrlsInText(
      "GET https://u:p@a.example/mcp?api_key=K1 failed, input: 'http://b.example?token=K2'",
    );
    expect(out).toBe(
      "GET https://a.example/mcp?<redacted> failed, input: 'http://b.example?<redacted>'",
    );
  });

  it("leaves other text and plain URLs untouched", () => {
    const text = "is this ok? see https://a.example/docs, user@example.com";
    expect(redactUrlsInText(text)).toBe(text);
  });
});
