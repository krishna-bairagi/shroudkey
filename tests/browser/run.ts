import { existsSync } from "node:fs";
import { extname, join, resolve } from "node:path";

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

const root = resolve(import.meta.dir, "../../apps/playground/public");
const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(req) {
    const pathname = new URL(req.url).pathname;
    const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    const target = resolve(root, rel);
    if (!target.startsWith(root) || !existsSync(target)) {
      return new Response("Not Found", { status: 404 });
    }
    const ext = extname(target);
    return new Response(Bun.file(target), {
      headers: { "content-type": MIME[ext] ?? "application/octet-stream" },
    });
  },
});

try {
  const proc = Bun.spawn(["node", join(import.meta.dir, "smoke.mjs")], {
    env: { ...process.env, PLAYGROUND: server.url.href },
    stdout: "inherit",
    stderr: "inherit",
  });
  process.exitCode = await proc.exited;
} finally {
  server.stop(true);
}
