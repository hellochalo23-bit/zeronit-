import { createReadStream, type ReadStream } from "node:fs";
import type { Writable } from "node:stream";

function streamExport(source: ReadStream, res: Writable): void {
  source.on("error", () => res.destroy());
  res.on("error", () => source.destroy());
  source.pipe(res);
}

export function serveFile(filePath: string, res: Writable): void {
  const source = createReadStream(filePath, { highWaterMark: 64 });
  res.once("close", () => source.destroy());
  streamExport(source, res);
}
