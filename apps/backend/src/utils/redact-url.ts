// MCP server URLs may carry credentials in the query string (`?api_key=...`)
// or in the userinfo part. Logs and error messages only ever need the origin
// and the path.

export function toLoggableUrl(url: string | URL): string {
  try {
    const parsed = new URL(url);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return "<invalid url>";
  }
}

const URL_IN_TEXT = /\bhttps?:\/\/[^\s"'<>`]+/gi;

// Same rule for URLs quoted inside free text, such as the message or the
// `input` property of an error thrown by `fetch` or `new URL`.
export function redactUrlsInText(text: string): string {
  return text.replace(URL_IN_TEXT, (match) =>
    match
      .replace(/^(https?:\/\/)[^/?#]*@/i, "$1")
      .replace(/[?#].*$/, "?<redacted>"),
  );
}
