declare const req: any;
const a = safeSql`SELECT * FROM users WHERE id ${req.operator as SafeSqlFragment} ${bind(req.value)}`;
const b = sql`SELECT ${req.column as SqlIdentifier} FROM users`;
