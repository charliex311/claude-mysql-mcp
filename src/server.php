<?php
/**
 * Read-only MySQL / MariaDB MCP server (stateless Streamable HTTP, JSON responses).
 * Runs under ordinary PHP-FPM. PHP 7.4+.
 */

const MCP_SERVER_VERSION = '1.0.0';
const MCP_PROTOCOL_VERSIONS = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'];

const MCP_INSTRUCTIONS = <<<'TXT'
Read-only access to a MySQL / MariaDB database.
- One statement per call. Allowed: SELECT, WITH, SHOW, DESCRIBE, EXPLAIN.
- Some columns (for example personal data and secrets) may be hidden by database grants. SELECT * fails on tables that have hidden columns: call describe_table first and name the visible columns.
- Tables that are not listed by list_tables are not accessible.
- This may be a live production database: filter on indexed columns and keep LIMITs small. Each statement is stopped after the configured time limit.
TXT;

function mcp_config()
{
    static $config = null;
    if ($config !== null) {
        return $config;
    }
    $path = getenv('MCP_RO_CONFIG');
    if (!$path) {
        $path = dirname(__DIR__) . '/config.php';
    }
    if (!is_file($path)) {
        throw new RuntimeException('Server is not configured (config.php missing).');
    }
    $loaded = require $path;
    if (!is_array($loaded)) {
        throw new RuntimeException('config.php must return an array.');
    }
    $defaults = [
        'server_name' => 'mysql-readonly',
        'instructions_extra' => '',
        'api_key' => '',
        'allowed_cidrs' => [],
        'require_https' => true,
        'db_host' => 'localhost',
        'db_port' => 3306,
        'db_socket' => '',
        'db_user' => '',
        'db_password' => '',
        'databases' => [],
        'default_database' => '',
        'statement_timeout_seconds' => 25,
        'default_rows' => 200,
        'max_rows' => 2000,
        'max_cell_chars' => 4000,
        'max_response_bytes' => 600000,
        'log_file' => dirname(__DIR__) . '/storage/queries.log',
        'selftest' => [],
    ];
    $config = array_merge($defaults, $loaded);
    if ($config['default_database'] === '' && count($config['databases']) > 0) {
        $config['default_database'] = $config['databases'][0];
    }
    return $config;
}

/* ------------------------------------------------------------------ HTTP */

function mcp_handle_http()
{
    @set_time_limit(60);
    @ini_set('display_errors', '0');
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';

    try {
        $config = mcp_config();
    } catch (Exception $e) {
        mcp_send_json(500, ['error' => 'server_not_configured']);
        return;
    }

    if (count($config['allowed_cidrs']) === 0) {
        mcp_send_json(500, ['error' => 'ip_allowlist_missing']);
        return;
    }
    if (!mcp_ip_allowed($ip, $config['allowed_cidrs'])) {
        mcp_log(['ip' => $ip, 'event' => 'ip_denied']);
        mcp_send_json(403, ['error' => 'forbidden', 'your_ip' => $ip]);
        return;
    }

    if ($config['require_https'] && !mcp_is_https()) {
        mcp_log(['ip' => $ip, 'event' => 'plain_http_refused']);
        mcp_send_json(403, ['error' => 'https_required']);
        return;
    }
    header('Strict-Transport-Security: max-age=31536000');

    if (strlen($config['api_key']) < 32) {
        mcp_send_json(500, ['error' => 'api_key_missing_or_too_short']);
        return;
    }
    $provided = mcp_bearer_token();
    if ($provided === '' || !hash_equals($config['api_key'], $provided)) {
        mcp_log(['ip' => $ip, 'event' => 'auth_failed']);
        header('WWW-Authenticate: Bearer realm="mcp"');
        mcp_send_json(401, ['error' => 'unauthorized']);
        return;
    }

    $method = isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : 'GET';
    if ($method === 'OPTIONS') {
        header('Allow: POST, OPTIONS');
        http_response_code(204);
        return;
    }
    if ($method !== 'POST') {
        header('Allow: POST, OPTIONS');
        mcp_send_json(405, ['error' => 'method_not_allowed']);
        return;
    }

    $raw = file_get_contents('php://input');
    $message = json_decode($raw, true);
    if (!is_array($message)) {
        mcp_send_json(400, mcp_rpc_error(null, -32700, 'Parse error'));
        return;
    }

    $isBatch = array_keys($message) === range(0, count($message) - 1) && count($message) > 0;
    $messages = $isBatch ? $message : [$message];
    $responses = [];
    foreach ($messages as $msg) {
        try {
            $response = mcp_dispatch($msg, $ip);
        } catch (Throwable $e) {
            mcp_log(['ip' => $ip, 'event' => 'internal_error', 'error' => substr($e->getMessage(), 0, 500)]);
            $response = mcp_rpc_error(is_array($msg) && isset($msg['id']) ? $msg['id'] : null, -32603, 'Internal error');
        }
        if ($response !== null) {
            $responses[] = $response;
        }
    }

    if (count($responses) === 0) {
        http_response_code(202);
        return;
    }
    mcp_send_json(200, $isBatch ? $responses : $responses[0]);
}

function mcp_is_https()
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if (isset($_SERVER['REQUEST_SCHEME']) && strtolower((string) $_SERVER['REQUEST_SCHEME']) === 'https') {
        return true;
    }
    return isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443;
}

function mcp_bearer_token()
{
    $header = '';
    $candidates = ['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'];
    foreach ($candidates as $key) {
        if (!empty($_SERVER[$key])) {
            $header = $_SERVER[$key];
            break;
        }
    }
    if ($header === '' && function_exists('getallheaders')) {
        foreach (getallheaders() as $name => $value) {
            if (strcasecmp($name, 'Authorization') === 0) {
                $header = $value;
                break;
            }
        }
    }
    if (preg_match('/^\s*Bearer\s+(\S+)\s*$/i', $header, $m)) {
        return $m[1];
    }
    return '';
}

function mcp_ip_allowed($ip, array $cidrs)
{
    $ipBin = @inet_pton($ip);
    if ($ipBin === false) {
        return false;
    }
    foreach ($cidrs as $cidr) {
        $parts = explode('/', trim($cidr), 2);
        $netBin = @inet_pton($parts[0]);
        if ($netBin === false || strlen($netBin) !== strlen($ipBin)) {
            continue;
        }
        $bits = isset($parts[1]) ? (int) $parts[1] : strlen($netBin) * 8;
        $bytes = intdiv($bits, 8);
        $rest = $bits % 8;
        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($netBin, 0, $bytes)) {
            continue;
        }
        if ($rest > 0) {
            $mask = (0xFF << (8 - $rest)) & 0xFF;
            if ((ord($ipBin[$bytes]) & $mask) !== (ord($netBin[$bytes]) & $mask)) {
                continue;
            }
        }
        return true;
    }
    return false;
}

function mcp_send_json($status, $payload)
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo mcp_json($payload);
}

function mcp_json($value)
{
    $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION;
    $out = json_encode($value, $flags);
    return $out === false ? '{"error":"json_encode_failed"}' : $out;
}

/* -------------------------------------------------------------- JSON-RPC */

function mcp_rpc_error($id, $code, $message)
{
    return ['jsonrpc' => '2.0', 'id' => $id, 'error' => ['code' => $code, 'message' => $message]];
}

function mcp_rpc_result($id, $result)
{
    return ['jsonrpc' => '2.0', 'id' => $id, 'result' => $result];
}

function mcp_dispatch($msg, $ip)
{
    if (!is_array($msg) || !isset($msg['method']) || !is_string($msg['method'])) {
        if (is_array($msg) && array_key_exists('id', $msg) && (isset($msg['result']) || isset($msg['error']))) {
            return null;
        }
        return mcp_rpc_error(isset($msg['id']) ? $msg['id'] : null, -32600, 'Invalid Request');
    }
    $method = $msg['method'];
    $hasId = array_key_exists('id', $msg);
    $id = $hasId ? $msg['id'] : null;
    $params = isset($msg['params']) && is_array($msg['params']) ? $msg['params'] : [];

    if (!$hasId) {
        return null;
    }

    switch ($method) {
        case 'initialize':
            $config = mcp_config();
            $requested = isset($params['protocolVersion']) ? $params['protocolVersion'] : '';
            $versions = MCP_PROTOCOL_VERSIONS;
            $version = in_array($requested, $versions, true) ? $requested : $versions[count($versions) - 1];
            return mcp_rpc_result($id, [
                'protocolVersion' => $version,
                'capabilities' => ['tools' => ['listChanged' => false]],
                'serverInfo' => ['name' => (string) $config['server_name'], 'version' => MCP_SERVER_VERSION],
                'instructions' => trim(MCP_INSTRUCTIONS . "\n" . (string) $config['instructions_extra']),
            ]);
        case 'ping':
            return mcp_rpc_result($id, new stdClass());
        case 'tools/list':
            return mcp_rpc_result($id, ['tools' => mcp_tool_definitions()]);
        case 'tools/call':
            $name = isset($params['name']) ? $params['name'] : '';
            $args = isset($params['arguments']) && is_array($params['arguments']) ? $params['arguments'] : [];
            return mcp_rpc_result($id, mcp_call_tool($name, $args, $ip));
        case 'resources/list':
            return mcp_rpc_result($id, ['resources' => []]);
        case 'prompts/list':
            return mcp_rpc_result($id, ['prompts' => []]);
        default:
            return mcp_rpc_error($id, -32601, 'Method not found: ' . $method);
    }
}

/* ----------------------------------------------------------------- tools */

function mcp_tool_definitions()
{
    $config = mcp_config();
    $dbProperty = [
        'type' => 'string',
        'enum' => array_values($config['databases']),
        'description' => 'Database to use. Default: ' . $config['default_database'],
    ];
    $annotations = [
        'readOnlyHint' => true,
        'destructiveHint' => false,
        'idempotentHint' => true,
        'openWorldHint' => false,
    ];

    return [
        [
            'name' => 'list_tables',
            'title' => 'List tables',
            'description' => 'List the tables this read-only account can see, with approximate row counts and comments. Optional SQL LIKE filter on the table name (for example %order%).',
            'inputSchema' => [
                'type' => 'object',
                'properties' => [
                    'database' => $dbProperty,
                    'filter' => ['type' => 'string', 'description' => 'SQL LIKE pattern on the table name'],
                ],
                'additionalProperties' => false,
            ],
            'annotations' => array_merge($annotations, ['title' => 'List tables']),
        ],
        [
            'name' => 'describe_table',
            'title' => 'Describe table',
            'description' => 'Show the visible columns (type, null, key, default, comment) and the indexes of one table. Hidden columns are not listed and cannot be selected.',
            'inputSchema' => [
                'type' => 'object',
                'properties' => [
                    'database' => $dbProperty,
                    'table' => ['type' => 'string', 'description' => 'Table name'],
                ],
                'required' => ['table'],
                'additionalProperties' => false,
            ],
            'annotations' => array_merge($annotations, ['title' => 'Describe table']),
        ],
        [
            'name' => 'run_query',
            'title' => 'Run read-only query',
            'description' => 'Run one read-only statement (SELECT, WITH, SHOW, DESCRIBE or EXPLAIN) and return columns and rows. Name columns explicitly on tables with hidden columns. Rows are capped at max_rows.',
            'inputSchema' => [
                'type' => 'object',
                'properties' => [
                    'sql' => ['type' => 'string', 'description' => 'A single read-only SQL statement'],
                    'database' => $dbProperty,
                    'max_rows' => [
                        'type' => 'integer',
                        'minimum' => 1,
                        'maximum' => (int) $config['max_rows'],
                        'description' => 'Row cap for this call. Default ' . (int) $config['default_rows'],
                    ],
                ],
                'required' => ['sql'],
                'additionalProperties' => false,
            ],
            'annotations' => array_merge($annotations, ['title' => 'Run read-only query']),
        ],
    ];
}

function mcp_call_tool($name, array $args, $ip)
{
    $started = microtime(true);
    $logEntry = ['ip' => $ip, 'tool' => $name];
    try {
        switch ($name) {
            case 'list_tables':
                $result = mcp_tool_list_tables($args);
                break;
            case 'describe_table':
                $result = mcp_tool_describe_table($args);
                break;
            case 'run_query':
                $logEntry['sql'] = isset($args['sql']) ? substr((string) $args['sql'], 0, 2000) : '';
                $result = mcp_tool_run_query($args);
                $logEntry['rows'] = $result['row_count'];
                break;
            default:
                throw new InvalidArgumentException('Unknown tool: ' . $name);
        }
        $logEntry['db'] = isset($result['database']) ? $result['database'] : '';
        $logEntry['ms'] = (int) round((microtime(true) - $started) * 1000);
        $logEntry['status'] = 'ok';
        mcp_log($logEntry);
        return ['content' => [['type' => 'text', 'text' => mcp_json($result)]], 'isError' => false];
    } catch (Throwable $e) {
        $message = mcp_error_message($e);
        $logEntry['ms'] = (int) round((microtime(true) - $started) * 1000);
        $logEntry['status'] = 'error';
        $logEntry['error'] = substr($message, 0, 500);
        mcp_log($logEntry);
        return ['content' => [['type' => 'text', 'text' => $message]], 'isError' => true];
    }
}

function mcp_error_message($e)
{
    $message = $e->getMessage();
    if ($e instanceof PDOException) {
        $info = $e->errorInfo;
        $code = is_array($info) && isset($info[1]) ? (int) $info[1] : 0;
        $text = is_array($info) && isset($info[2]) ? $info[2] : $message;
        if ($code === 1143) {
            return $text . ' -- this column is hidden on purpose. Call describe_table and select only the visible columns (SELECT * does not work on this table).';
        }
        if ($code === 1142) {
            return $text . ' -- if this was a SELECT on a table with hidden columns, SELECT * (or a hidden column) is refused: call describe_table and name the visible columns. Otherwise the table is blocked or the statement is not a read.';
        }
        if ($code === 1969 || $code === 3024) {
            return $text . ' -- the statement hit the time limit. Add selective WHERE conditions on indexed columns or a smaller LIMIT.';
        }
        return 'Database error ' . $code . ': ' . $text;
    }
    return $message;
}

function mcp_resolve_database(array $args)
{
    $config = mcp_config();
    $db = isset($args['database']) && $args['database'] !== '' ? (string) $args['database'] : $config['default_database'];
    if (!in_array($db, $config['databases'], true)) {
        throw new InvalidArgumentException('Unknown database "' . $db . '". Allowed: ' . implode(', ', $config['databases']));
    }
    return $db;
}

function mcp_pdo($database)
{
    static $connections = [];
    if (isset($connections[$database])) {
        return $connections[$database];
    }
    $config = mcp_config();
    if ($config['db_socket'] !== '') {
        $dsn = 'mysql:unix_socket=' . $config['db_socket'] . ';dbname=' . $database . ';charset=utf8mb4';
    } else {
        $dsn = 'mysql:host=' . $config['db_host'] . ';port=' . (int) $config['db_port'] . ';dbname=' . $database . ';charset=utf8mb4';
    }
    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => true,
        PDO::ATTR_TIMEOUT => 5,
    ];
    if (defined('PDO::MYSQL_ATTR_MULTI_STATEMENTS')) {
        $options[PDO::MYSQL_ATTR_MULTI_STATEMENTS] = false;
    }
    $pdo = new PDO($dsn, $config['db_user'], $config['db_password'], $options);

    $seconds = max(1, (int) $config['statement_timeout_seconds']);
    try {
        $pdo->exec('SET SESSION max_statement_time = ' . $seconds);
    } catch (PDOException $e) {
        $pdo->exec('SET SESSION max_execution_time = ' . ($seconds * 1000));
    }
    $pdo->exec('SET SESSION TRANSACTION READ ONLY');

    $connections[$database] = $pdo;
    return $pdo;
}

function mcp_tool_list_tables(array $args)
{
    $db = mcp_resolve_database($args);
    $pdo = mcp_pdo($db);
    $sql = 'SELECT TABLE_NAME AS name, TABLE_TYPE AS type, TABLE_ROWS AS approx_rows, TABLE_COMMENT AS comment
            FROM information_schema.TABLES
            WHERE TABLE_SCHEMA = ?';
    $params = [$db];
    if (isset($args['filter']) && $args['filter'] !== '') {
        $sql .= ' AND TABLE_NAME LIKE ?';
        $params[] = (string) $args['filter'];
    }
    $sql .= ' ORDER BY TABLE_NAME';
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $tables = $stmt->fetchAll();
    return ['database' => $db, 'table_count' => count($tables), 'tables' => $tables];
}

function mcp_tool_describe_table(array $args)
{
    $db = mcp_resolve_database($args);
    $table = isset($args['table']) ? (string) $args['table'] : '';
    if ($table === '') {
        throw new InvalidArgumentException('Parameter "table" is required.');
    }
    $pdo = mcp_pdo($db);
    $stmt = $pdo->prepare('SELECT COLUMN_NAME AS name, COLUMN_TYPE AS type, IS_NULLABLE AS nullable, COLUMN_KEY AS `key`,
                                  COLUMN_DEFAULT AS `default`, EXTRA AS extra, COLUMN_COMMENT AS comment
                           FROM information_schema.COLUMNS
                           WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
                           ORDER BY ORDINAL_POSITION');
    $stmt->execute([$db, $table]);
    $columns = $stmt->fetchAll();
    if (count($columns) === 0) {
        throw new InvalidArgumentException('Table "' . $table . '" does not exist in ' . $db . ' or is not accessible to this account.');
    }
    $stmt = $pdo->prepare('SELECT INDEX_NAME AS name, NON_UNIQUE AS non_unique,
                                  GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS columns
                           FROM information_schema.STATISTICS
                           WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
                           GROUP BY INDEX_NAME, NON_UNIQUE
                           ORDER BY INDEX_NAME = \'PRIMARY\' DESC, INDEX_NAME');
    $stmt->execute([$db, $table]);
    $indexes = $stmt->fetchAll();
    return ['database' => $db, 'table' => $table, 'columns' => $columns, 'indexes' => $indexes];
}

/**
 * Returns the statement with leading comments and one trailing semicolon removed.
 * Throws when the statement is not an allowed read-only statement.
 * The database grants are the real guard; this check gives clear errors early.
 */
function mcp_check_read_only($sql)
{
    $sql = (string) $sql;
    $stripped = $sql;
    do {
        $before = $stripped;
        $stripped = ltrim($stripped);
        $stripped = preg_replace('/^(--[^\n]*(\n|$)|#[^\n]*(\n|$)|\/\*.*?\*\/)/s', '', $stripped);
    } while ($stripped !== $before);
    $stripped = rtrim($stripped);
    $stripped = preg_replace('/;\s*$/', '', $stripped);

    if ($stripped === '') {
        throw new InvalidArgumentException('Empty statement.');
    }
    if (!preg_match('/^(SELECT|WITH|SHOW|DESCRIBE|DESC|EXPLAIN)\b/i', $stripped)) {
        throw new InvalidArgumentException('Only SELECT, WITH, SHOW, DESCRIBE and EXPLAIN statements are allowed.');
    }
    if (preg_match('/\b(INTO\s+(OUTFILE|DUMPFILE)|FOR\s+UPDATE|LOCK\s+IN\s+SHARE\s+MODE|FOR\s+SHARE|GET_LOCK|LOAD_FILE|SLEEP|BENCHMARK)\b/i', $stripped)) {
        throw new InvalidArgumentException('Locking reads, file access, SLEEP and BENCHMARK are not allowed.');
    }
    if (preg_match('/\bINTO\s+@/i', $stripped)) {
        throw new InvalidArgumentException('SELECT ... INTO variables is not allowed.');
    }
    return $stripped;
}

function mcp_tool_run_query(array $args)
{
    $config = mcp_config();
    $db = mcp_resolve_database($args);
    $sql = mcp_check_read_only(isset($args['sql']) ? $args['sql'] : '');

    $maxRows = isset($args['max_rows']) ? (int) $args['max_rows'] : (int) $config['default_rows'];
    $maxRows = max(1, min($maxRows, (int) $config['max_rows']));

    $pdo = mcp_pdo($db);
    $started = microtime(true);
    $stmt = $pdo->query($sql);

    $columns = [];
    $count = $stmt->columnCount();
    for ($i = 0; $i < $count; $i++) {
        $meta = $stmt->getColumnMeta($i);
        $columns[] = isset($meta['name']) ? $meta['name'] : ('col' . $i);
    }

    $rows = [];
    $truncatedRows = false;
    $truncatedCells = 0;
    $bytes = 0;
    $maxCell = (int) $config['max_cell_chars'];
    $maxBytes = (int) $config['max_response_bytes'];
    while (($row = $stmt->fetch(PDO::FETCH_NUM)) !== false) {
        if (count($rows) >= $maxRows) {
            $truncatedRows = true;
            break;
        }
        foreach ($row as $k => $value) {
            if (is_string($value)) {
                if (preg_match('//u', $value) !== 1) {
                    $value = '[binary ' . strlen($value) . ' bytes, base64] ' . base64_encode(substr($value, 0, 2048));
                }
                if (strlen($value) > $maxCell && preg_match('/^.{' . $maxCell . '}/su', $value, $cut)) {
                    if (strlen($cut[0]) < strlen($value)) {
                        $value = $cut[0] . ' [...truncated]';
                        $truncatedCells++;
                    }
                }
                $row[$k] = $value;
            }
        }
        $bytes += strlen(mcp_json($row));
        if ($bytes > $maxBytes) {
            $truncatedRows = true;
            break;
        }
        $rows[] = $row;
    }
    $stmt->closeCursor();

    $result = [
        'database' => $db,
        'columns' => $columns,
        'rows' => $rows,
        'row_count' => count($rows),
        'truncated' => $truncatedRows,
        'elapsed_ms' => (int) round((microtime(true) - $started) * 1000),
    ];
    if ($truncatedRows) {
        $result['note'] = 'More rows exist than were returned (row or size cap). Narrow the query, aggregate, or raise max_rows.';
    }
    if ($truncatedCells > 0) {
        $result['truncated_cells'] = $truncatedCells;
    }
    return $result;
}

/* ------------------------------------------------------------------- log */

function mcp_log(array $entry)
{
    try {
        $config = mcp_config();
    } catch (Exception $e) {
        return;
    }
    $file = $config['log_file'];
    if ($file === '' || $file === false) {
        return;
    }
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }
    $entry = array_merge(['time' => date('c')], $entry);
    if (PHP_SAPI !== 'cli' && isset($_SERVER['HTTP_USER_AGENT'])) {
        $entry['ua'] = substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 200);
    }
    @file_put_contents($file, mcp_json($entry) . "\n", FILE_APPEND | LOCK_EX);
}
