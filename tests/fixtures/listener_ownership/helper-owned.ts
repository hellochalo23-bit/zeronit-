import { EventEmitter } from "node:events";
import type { Writable } from "node:stream";

const updates = new EventEmitter();

function attach(hub: EventEmitter, response: Writable, sink: string[]): void {
  const onNotice = (value: string) => sink.push(value);
  hub.on("notice", onNotice);
  response.once("close", () => hub.off("notice", onNotice));
}

export function serve(response: Writable, sink: string[]): void {
  attach(updates, response, sink);
}
