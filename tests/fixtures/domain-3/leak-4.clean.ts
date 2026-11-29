import { Readable, PassThrough } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { test } from 'vitest';

test('short in-memory fixture', () => {
  Readable.from(['fixture']).pipe(new PassThrough());
});

export async function transfer(source, destination) {
  await pipeline(source, destination);
}
