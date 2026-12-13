// SPDX-License-Identifier: Apache-2.0
// The relay on this computer, over an in-memory database: for PassBook's end-to-end tests and for trying a
// pairing without deploying anything. Prints `listening <port>` once it is ready.
//
//   node relay/scripts/serve-local.ts [port]      (0, the default, picks a free port)
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { Database } from "../test/helpers.ts";
import { handleRelay } from "../src/index.ts";
import { OPEN_PLAN } from "../src/plan.ts";

const database = new Database();
database.db.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
const options = { planFor: () => ({ ...OPEN_PLAN }) };

const server = createServer(async (incoming, outgoing) => {
  const chunks: Buffer[] = [];
  for await (const chunk of incoming) chunks.push(chunk as Buffer);
  const body = Buffer.concat(chunks);
  const headers = new Headers();
  for (const [name, value] of Object.entries(incoming.headers)) if (typeof value === "string") headers.set(name, value);
  const request = new Request(`http://${incoming.headers.host}${incoming.url}`, {
    method: incoming.method, headers, body: ["GET", "HEAD"].includes(incoming.method || "") ? undefined : body,
  });
  let response: Response;
  try {
    response = (await handleRelay(request, database as unknown as D1Database, options))
      ?? Response.json({ ok: false, error: "Not found." }, { status: 404 });
  } catch (error) {
    console.error(error);
    response = Response.json({ ok: false, error: "relay error" }, { status: 500 });
  }
  const sent: Record<string, string> = { "content-type": response.headers.get("content-type") || "application/json" };
  response.headers.forEach((value, name) => { if (name !== "content-type") sent[name] = value; });
  outgoing.writeHead(response.status, sent);
  outgoing.end(Buffer.from(await response.arrayBuffer()));
});
server.listen(Number(process.argv[2] || 0), "127.0.0.1", () => {
  const address = server.address();
  console.log(`listening ${typeof address === "object" && address ? address.port : ""}`);
});
