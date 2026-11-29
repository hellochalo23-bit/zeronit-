export class FnHelperOracle {
  constructor(private knex: any) {}

  json(table: string, column: string, path: string) {
    if (!/^[A-Za-z0-9_.\[\]]+$/.test(path)) {
      throw new Error('Invalid JSON path');
    }
    return this.knex.raw(`JSON_VALUE(??.??, '${path}' RETURNING NUMBER)`, [table, column]);
  }
}

export function getColumnWithAlias(knex, alias: string) {
  const result = 'COUNT(*)';
  return knex.raw(result + ' AS ??', [`${alias}`]);
}

export function wrapCompiledSubquery(knex) {
  const { sql, bindings } = knex.select('id').from('users').where('status', 'active').toSQL();
  return knex.raw(`(${sql})`, bindings);
}
