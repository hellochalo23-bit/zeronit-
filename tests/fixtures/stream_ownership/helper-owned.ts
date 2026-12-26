import { createReadStream, type ReadStream } from "node:fs";
import type { Writable } from "node:stream";
import { pipeline } from "node:stream/promises";

async function streamExport(source: ReadStream, res: Writable): Promise<void> {
  await pipeline(source, res);
}

export async function serveFile(filePath: string, res: Writable): Promise<void> {
  const source = createReadStream(filePath, { highWaterMark: 64 });
  await streamExport(source, res);
}
