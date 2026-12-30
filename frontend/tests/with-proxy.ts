import { createServer, type RequestListener } from "node:http";
import type { AddressInfo } from "node:net";
import { createServer as createViteServer } from "vite";

export async function withProxy(
  handle: RequestListener,
  visit: (origin: string) => Promise<void>,
) {
  const backend = createServer(handle);
  await new Promise<void>((resolve) => backend.listen(0, "127.0.0.1", resolve));
  const previous = process.env.PERO_API_ORIGIN;
  process.env.PERO_API_ORIGIN = `http://127.0.0.1:${(backend.address() as AddressInfo).port}`;
  let vite;
  try {
    vite = await createViteServer({
      server: { host: "127.0.0.1", port: 0, strictPort: true },
    });
    await vite.listen();
    await visit(
      `http://127.0.0.1:${(vite.httpServer!.address() as AddressInfo).port}`,
    );
  } finally {
    if (previous === undefined) delete process.env.PERO_API_ORIGIN;
    else process.env.PERO_API_ORIGIN = previous;
    await vite?.close();
    await new Promise<void>((resolve, reject) =>
      backend.close((error) => (error ? reject(error) : resolve())),
    );
  }
}
