export function unsafeTableConcat(knex, tableName: string, id: string) {
  return knex.raw(`SELECT * FROM ${tableName} WHERE id = ?`, [id]);
}

export function unsafeOrderConcat(knex, rawOrder: string) {
  return knex.raw(`SELECT * FROM users ORDER BY ${rawOrder}`);
}
