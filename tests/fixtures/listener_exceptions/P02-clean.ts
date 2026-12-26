import type { EventEmitter } from "node:events";

export function subscribeStepUpdates(
  bus: EventEmitter,
  sink: string[]
): () => void {
  const onStep = (step: unknown): void => {
    sink.push(String(step));
  };
  let active = true;
  bus.on("step", onStep);
  return () => {
    if (!active) return;
    active = false;
    bus.off("step", onStep);
  };
}

export async function runStepWorkflow(
  bus: EventEmitter,
  sink: string[],
  shouldFail: boolean
): Promise<string[]> {
  const unsubscribe = subscribeStepUpdates(bus, sink);
  try {
    bus.emit("step", "started");
    if (shouldFail) {
      throw new Error("STEP_FAILED");
    }
    await Promise.resolve();
    bus.emit("step", "finished");
    return sink;
  } finally {
    unsubscribe();
  }
}
