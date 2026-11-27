// Local ciphertext-only storage harness. This is not a DragBin backend mock or
// evidence that the deployed DragBin product has passed end-to-end testing.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';

const bundle = await readFile(new URL('../../dist/index.mjs', import.meta.url));
const files = new Map();
const server = createServer(async (request, response) => {
  if (request.method === 'GET' && request.url === '/') {
    response.writeHead(200, { 'content-type': 'text/html' });
    response.end('<!doctype html><title>Local crypto storage harness</title>');
  } else if (request.method === 'GET' && request.url === '/crypto.mjs') {
    response.writeHead(200, { 'content-type': 'text/javascript' });
    response.end(bundle);
  } else if (/^\/files\/[a-z0-9-]+$/.test(request.url ?? '')) {
    if (request.method === 'PUT') {
      const parts = [];
      let size = 0;
      for await (const part of request) {
        size += part.length;
        if (size > 2 * 1024 * 1024) {
          response.writeHead(413).end();
          return;
        }
        parts.push(part);
      }
      files.set(request.url, Buffer.concat(parts));
      response.writeHead(201).end();
    } else if (request.method === 'GET' && files.has(request.url)) {
      response.writeHead(200, { 'content-type': 'application/octet-stream' });
      response.end(files.get(request.url));
    } else response.writeHead(404).end();
  } else response.writeHead(404).end();
});
server.listen(41739, '127.0.0.1');
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => server.close(() => process.exit()));
