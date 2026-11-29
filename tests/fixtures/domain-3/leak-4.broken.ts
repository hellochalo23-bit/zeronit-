import { Transform, PassThrough } from 'node:stream';
import zlib from 'node:zlib';

export function decompressPayload(stream) {
  const checker = new Transform({ transform(chunk, _, next) { next(null, chunk); } });
  const output = new PassThrough();
  stream.pipe(checker);
  checker.pipe(zlib.createUnzip()).pipe(output);
  return output;
}
