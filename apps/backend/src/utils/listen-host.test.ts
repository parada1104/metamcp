import http from "node:http";
import { type AddressInfo } from "node:net";

import { describe, expect, it } from "vitest";

import { getListenHost } from "./listen-host";

describe("getListenHost", () => {
  it("stays on loopback unless BACKEND_HOST is set", () => {
    expect(getListenHost({})).toBe("127.0.0.1");
    expect(getListenHost({ BACKEND_HOST: "  " })).toBe("127.0.0.1");
    expect(getListenHost({ BACKEND_HOST: "0.0.0.0" })).toBe("0.0.0.0");
  });

  it("binds a server to loopback only", async () => {
    const server = http.createServer();
    await new Promise<void>((resolve) =>
      server.listen(0, getListenHost({}), resolve),
    );
    const { address } = server.address() as AddressInfo;
    await new Promise((resolve) => server.close(resolve));
    expect(address).toBe("127.0.0.1");
  });
});
