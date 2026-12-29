import { EventEmitter } from "node:events";
import type { Writable } from "node:stream";

const updates = new EventEmitter();

function attach(hub: EventEmitter, sink: string[]): () => void {
  const onNotice = (value: string) => sink.push(value);
  hub.on("notice", onNotice);
  return () => hub.off("notice", onNotice);
}

export function serve(response: Writable, sink: string[]): void {
  const detach = attach(updates, sink);
  response.once("close", detach);
}
