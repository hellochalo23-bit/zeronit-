declare const req: any;
const a = safeSql`SELECT * FROM users WHERE id ${toSafeOperator(req.operator)} ${bind(req.value)}`;
const b = safeSql`SELECT ${"id" as SafeSqlFragment} FROM users`;
const c = safeSql`SELECT * FROM users WHERE id = ${req.value}`;
const d = safeSql`SELECT ${toSafeOperator(req.operator) as SafeSqlFragment}`;
const e = html`<div>${req.value as SafeSqlFragment}</div>`;
