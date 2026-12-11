import { createServer } from "node:http";
import { databaseUrl, settings } from "./config.ts";
import { json } from "./http.ts";
import { sessionHandler } from "./session.ts";
import { workspaceHandler } from "./workspace.ts";
import { openDatabase } from "./store.ts";

process.umask(0o077);

async function main() {
  const db = await openDatabase(databaseUrl);
  const config = settings();
  const sessions = sessionHandler(db, config);
  const workspace = workspaceHandler(db, config);
  const port = Number(process.env.PADID_VPN_PORT ?? "4176");
  const server = createServer({ requestTimeout: 10_000, maxHeaderSize: 8192 }, (req, res) => {
    const handle = req.url === "/api/workspace" ? workspace : sessions;
    void handle(req, res).catch(() => {
      if (res.headersSent) return res.destroy();
      json(res, 500, { error: "server_error" });
    });
  });
  server.listen(port, "127.0.0.1", () => console.log(`Padid VPN API listening on 127.0.0.1:${port}`));
}

void main();
