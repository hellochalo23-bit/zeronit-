import fs from 'node:fs';

export function getPluginPath(customPath: string) {
  try {
    fs.statSync(customPath);
    return customPath;
  } catch {
    return null;
  }
}

export async function processPaymentWithProbe() {
  try {
    fs.statSync('/tmp/payment-cache');
  } catch {}
}

export function parseDisplayBadge(rawUrl: string) {
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return rawUrl;
  }
}
