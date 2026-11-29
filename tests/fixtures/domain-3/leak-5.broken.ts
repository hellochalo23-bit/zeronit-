const dynamicTableCache = new Map<string, boolean>();
const DEFAULT_DRIVER = 'CORE_STORAGE';

export function checkTableTriggers(tableName: string) {
  dynamicTableCache.set(tableName, true);
  return dynamicTableCache.get(tableName);
}

export function register(DEFAULT_DRIVER: string) {
  dynamicTableCache.set(DEFAULT_DRIVER, true);
}

export function assign(ID: string) {
  dynamicTableCache.set(ID, 'static value');
}

export const singleParameter = DEFAULT_DRIVER => dynamicTableCache.set(DEFAULT_DRIVER, true);
export function destructured({ DEFAULT_DRIVER }) { dynamicTableCache.set(DEFAULT_DRIVER, true); }
export function blockShadow(input) {
  const { DEFAULT_DRIVER } = input;
  dynamicTableCache.set(DEFAULT_DRIVER, true);
}
