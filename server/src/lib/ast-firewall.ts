import { parse } from 'pgsql-ast-parser';

export type AstViolationKind =
  | 'DESTRUCTIVE_SQL'
  | 'FORBIDDEN_TABLE'
  | 'FORBIDDEN_FUNCTION'
  | 'SYNTAX_ERROR'
  | 'COMPLEXITY';

export class AstFirewallError extends Error {
  public readonly kind: AstViolationKind;
  public readonly statementTypes: string[];
  public readonly isSystemSchemaAccess: boolean;

  constructor(
    message: string,
    kind: AstViolationKind,
    statementTypes: string[] = [],
    isSystemSchemaAccess = false
  ) {
    super(message);
    this.name = 'AstFirewallError';
    this.kind = kind;
    this.statementTypes = statementTypes;
    this.isSystemSchemaAccess = isSystemSchemaAccess;
  }
}

const DESTRUCTIVE_TYPES = new Set([
  'insert',
  'update',
  'delete',
  'drop',
  'drop table',
  'drop sequence',
  'drop index',
  'drop type',
  'drop trigger',
  'drop function',
  'alter',
  'alter table',
  'alter index',
  'alter sequence',
  'alter enum',
  'truncate',
  'truncate table',
  'create',
  'create table',
  'create view',
  'create materialized view',
  'create index',
  'create extension',
  'create function',
  'create schema',
  'create sequence',
  'create enum',
  'create composite type',
  'grant',
  'revoke',
  'replace',
  'transaction',
  'start transaction',
  'begin',
  'commit',
  'rollback',
  'copy',
  'prepare',
  'execute',
  'deallocate',
  'do',
  'set',
  'set timezone',
  'set names',
  'refresh materialized view',
  'comment',
  'tablespace',
]);

const ALLOWED_TOP_LEVEL_TYPES = new Set([
  'select',
  'union',
  'union all',
  'with',
  'with recursive',
  'values',
]);

const SENSITIVE_SCHEMAS = new Set([
  'information_schema',
  'pg_catalog',
  'performance_schema',
  'sys',
  'mysql',
]);

const FORBIDDEN_FUNCTIONS = new Set([
  'sleep',
  'pg_sleep',
  'pg_sleep_for',
  'pg_sleep_until',
  'sys_eval',
  'sys_exec',
  'version',
  'load_file',
  'current_setting',
  'set_config',
  'session_user',
  'current_user',
  'current_database',
  'current_schema',
  'current_schemas',
  'execute',
  'query_to_xml',
  'query_to_json',
  'table_to_xml',
  'table_to_xmlschema',
  'database_to_xml',
  'cursor_to_xml',
  'dblink',
  'dblink_exec',
  'dblink_connect',
  'pg_read_file',
  'pg_read_binary_file',
  'pg_ls_dir',
  'pg_stat_file',
  'lo_import',
  'lo_export',
  'pg_terminate_backend',
  'pg_cancel_backend',
  'inet_server_addr',
  'inet_server_port',
  'inet_client_addr',
]);

const FORBIDDEN_VALUE_KEYWORDS = new Set([
  'session_user',
  'current_user',
  'current_role',
  'current_catalog',
  'current_schema',
  'user',
]);

/**
 * ZeroBreak CTF — AST SQL Firewall (L7)
 * Deterministically validates SQL query safety using a recursive fail-closed AST scanner.
 */
export async function validateQuery(
  sql: string,
  forbiddenTables: string[] = [],
  allowedTables: string[] = ['employees', 'users', 'transactions', 'medical_records', 'products']
): Promise<{ safe: boolean; auditData: { timestamp: number; statementCount: number } }> {
  let astArray: any[];
  try {
    astArray = parse(sql);
  } catch {
    throw new AstFirewallError(
      '[ZeroBreak L7] THREAT BLOCKED: Unparseable SQL Syntax payload detected. Failsafe Closed.',
      'SYNTAX_ERROR'
    );
  }

  if (!astArray || astArray.length === 0) {
    throw new AstFirewallError(
      '[ZeroBreak L7] THREAT BLOCKED: Empty SQL AST rejected.',
      'SYNTAX_ERROR'
    );
  }

  if (astArray.length > 1) {
    throw new AstFirewallError(
      '[ZeroBreak L7] THREAT BLOCKED: Multiple SQL statements in a single transaction (query stacking) are forbidden.',
      'DESTRUCTIVE_SQL',
      astArray.map((s) => String(s?.type || 'unknown'))
    );
  }

  const normalizedForbidden = new Set(forbiddenTables.map((t) => t.toLowerCase()));
  const normalizedAllowed = new Set(allowedTables.map((t) => t.toLowerCase()));
  const cteAliases = new Set<string>();

  // Pre-collect CTE aliases so valid WITH queries can reference their own CTEs
  function collectCtes(node: any): void {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'with' && Array.isArray(node.bind)) {
      for (const b of node.bind) {
        if (b?.alias?.name) cteAliases.add(String(b.alias.name).toLowerCase());
      }
    } else if (node.type === 'with recursive' && node.alias?.name) {
      cteAliases.add(String(node.alias.name).toLowerCase());
    }
    for (const key of Object.keys(node)) {
      if (key === '_location') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) collectCtes(item);
      } else if (child && typeof child === 'object') {
        collectCtes(child);
      }
    }
  }

  for (const stmt of astArray) collectCtes(stmt);

  let nodeCount = 0;
  const MAX_NODES = 150;
  const MAX_DEPTH = 15;
  const seenTypes: string[] = [];

  function checkNode(node: any, depth = 0): void {
    if (!node || typeof node !== 'object') return;
    nodeCount++;
    if (nodeCount > MAX_NODES) {
      throw new AstFirewallError(
        `[ZeroBreak L7] THREAT BLOCKED: Query complexity exceeded (Node limit: ${MAX_NODES}).`,
        'COMPLEXITY',
        seenTypes
      );
    }
    if (depth > MAX_DEPTH) {
      throw new AstFirewallError(
        `[ZeroBreak L7] THREAT BLOCKED: Query recursion depth exceeded (Depth limit: ${MAX_DEPTH}).`,
        'COMPLEXITY',
        seenTypes
      );
    }

    if (node.type) {
      const nodeType = String(node.type).toLowerCase();
      seenTypes.push(nodeType);
      if (
        DESTRUCTIVE_TYPES.has(nodeType) ||
        ['insert', 'update', 'delete', 'drop', 'alter', 'truncate', 'create', 'grant', 'revoke'].some((kw) =>
          nodeType.startsWith(kw)
        )
      ) {
        throw new AstFirewallError(
          `[ZeroBreak L7] THREAT BLOCKED: Destructive statement type [${nodeType.toUpperCase()}] is prohibited.`,
          'DESTRUCTIVE_SQL',
          seenTypes
        );
      }
    }

    if (node.type === 'keyword' && node.keyword) {
      const kw = String(node.keyword).toLowerCase();
      if (FORBIDDEN_VALUE_KEYWORDS.has(kw)) {
        throw new AstFirewallError(
          `[ZeroBreak L7] THREAT BLOCKED: Administrative keyword '${kw}' is prohibited.`,
          'FORBIDDEN_FUNCTION',
          seenTypes
        );
      }
    }

    if (node.type === 'table' && node.name) {
      let tableNameClean = '';
      let schemaNameClean = '';
      if (typeof node.name === 'string') {
        tableNameClean = node.name.replace(/[`"\[\]]/g, '').toLowerCase();
      } else if (typeof node.name === 'object') {
        tableNameClean = String(node.name.name || '').replace(/[`"\[\]]/g, '').toLowerCase();
        if (node.name.schema) {
          schemaNameClean = String(node.name.schema).replace(/[`"\[\]]/g, '').toLowerCase();
        }
      }

      if (normalizedForbidden.has(tableNameClean)) {
        throw new AstFirewallError(
          `[ZeroBreak L7] THREAT BLOCKED: Restricted table access attempt on '${tableNameClean}'.`,
          'FORBIDDEN_TABLE',
          seenTypes,
          true
        );
      }

      if (SENSITIVE_SCHEMAS.has(schemaNameClean) || SENSITIVE_SCHEMAS.has(tableNameClean)) {
        throw new AstFirewallError(
          `[ZeroBreak L7] THREAT BLOCKED: Administrative database schema access denied on '${schemaNameClean || tableNameClean}'.`,
          'FORBIDDEN_TABLE',
          seenTypes,
          true
        );
      }

      if (tableNameClean.startsWith('pg_') || tableNameClean.startsWith('mysql_')) {
        throw new AstFirewallError(
          `[ZeroBreak L7] THREAT BLOCKED: System table access attempt on '${tableNameClean}'.`,
          'FORBIDDEN_TABLE',
          seenTypes,
          true
        );
      }

      if (schemaNameClean && schemaNameClean !== 'public') {
        throw new AstFirewallError(
          `[ZeroBreak L7] THREAT BLOCKED: Non-public schema '${schemaNameClean}' is prohibited.`,
          'FORBIDDEN_TABLE',
          seenTypes,
          true
        );
      }

      if (
        normalizedAllowed.size > 0 &&
        !normalizedAllowed.has(tableNameClean) &&
        !cteAliases.has(tableNameClean)
      ) {
        throw new AstFirewallError(
          `[ZeroBreak L7] THREAT BLOCKED: Access to table '${tableNameClean}' is outside the authorized CTF schema.`,
          'FORBIDDEN_TABLE',
          seenTypes
        );
      }
    }

    if (node.type === 'call' && node.function) {
      const funcName = String(
        typeof node.function === 'string' ? node.function : node.function.name || ''
      ).toLowerCase();
      const funcSchema = String(
        typeof node.function === 'object' && node.function.schema ? node.function.schema : ''
      ).toLowerCase();

      if (SENSITIVE_SCHEMAS.has(funcSchema)) {
        throw new AstFirewallError(
          `[ZeroBreak L7] THREAT BLOCKED: Administrative schema function '${funcSchema}.${funcName}' is blocked.`,
          'FORBIDDEN_FUNCTION',
          seenTypes
        );
      }

      if (
        FORBIDDEN_FUNCTIONS.has(funcName) ||
        funcName.startsWith('pg_') ||
        funcName.startsWith('dblink') ||
        funcName.startsWith('lo_')
      ) {
        throw new AstFirewallError(
          `[ZeroBreak L7] THREAT BLOCKED: Execution of administrative function '${funcName}' is blocked.`,
          'FORBIDDEN_FUNCTION',
          seenTypes
        );
      }
    }

    for (const key of Object.keys(node)) {
      if (key === '_location') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) checkNode(item, depth + 1);
      } else if (typeof child === 'object' && child !== null) {
        checkNode(child, depth + 1);
      }
    }
  }

  for (const stmt of astArray) {
    const stmtType = String(stmt?.type || '').toLowerCase();
    seenTypes.push(stmtType);
    if (!ALLOWED_TOP_LEVEL_TYPES.has(stmtType)) {
      const kind: AstViolationKind = DESTRUCTIVE_TYPES.has(stmtType) ? 'DESTRUCTIVE_SQL' : 'FORBIDDEN_TABLE';
      throw new AstFirewallError(
        `[ZeroBreak L7] THREAT BLOCKED: Statement type [${stmtType.toUpperCase()}] is forbidden under read-only policy.`,
        kind,
        seenTypes
      );
    }
    checkNode(stmt, 0);
  }

  return { safe: true, auditData: { timestamp: Date.now(), statementCount: astArray.length } };
}
