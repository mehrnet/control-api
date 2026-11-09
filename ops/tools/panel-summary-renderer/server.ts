import { createServer } from 'node:http';
import { performance } from 'node:perf_hooks';
import { render, validate } from './render.ts';

const port = Number(process.env.PORT ?? 48902);
let renders = 0;
const server = createServer(async (request, response) => {
  if (request.method === 'GET' && request.url === '/health') {
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ status: 'ok', engine: 'typescript-skia', renders, image_cache: false }));
    return;
  }
  if (request.method !== 'POST' || request.url !== '/render') {
    response.writeHead(404); response.end(); return;
  }
  const chunks: Buffer[] = []; let size = 0;
  try {
    for await (const chunk of request) {
      size += chunk.length;
      if (size > 65536) { response.writeHead(413); response.end(); return; }
      chunks.push(chunk);
    }
    const data = validate(JSON.parse(Buffer.concat(chunks).toString('utf8')));
    const start = performance.now();
    const png = render(data);
    const elapsed = performance.now() - start;
    renders++;
    response.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': png.length,
      'Cache-Control': 'no-store', 'Server-Timing': `render;dur=${elapsed.toFixed(2)}` });
    response.end(png);
  } catch {
    response.writeHead(400, { 'Content-Type': 'application/json' });
    response.end('{"error":"invalid render request"}');
  }
});
server.requestTimeout = 5000; server.headersTimeout = 5000;
server.listen(port, process.env.HOST ?? '127.0.0.1', () => console.log(JSON.stringify({ status: 'ready', port })));
for (const signal of ['SIGTERM', 'SIGINT'] as const) {
  process.on(signal, () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(1), 5000).unref(); });
}
