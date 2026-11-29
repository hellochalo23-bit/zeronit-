const driverRegistry = new Map<string, unknown>();
const DEFAULT_DRIVER = 'CORE_STORAGE';

export function initializeDrivers() {
  driverRegistry.set('vercel', class VercelDriver {});
  driverRegistry.set('netlify', class NetlifyDriver {});
  driverRegistry.set(DEFAULT_DRIVER, class DefaultDriver {});
}
