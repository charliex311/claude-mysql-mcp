<?php
/**
 * Command-line check of a deployment. Read-only: the write probe uses
 * WHERE 1 = 0 and must be refused by the database anyway.
 *
 *   php selftest.php
 *
 * Probes come from the 'selftest' section of config.php.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require __DIR__ . '/src/server.php';

$failures = 0;

function check($ok, $label, $detail = '')
{
    global $failures;
    if (!$ok) {
        $failures++;
    }
    echo ($ok ? '[PASS] ' : '[FAIL] ') . $label . ($detail !== '' ? ' -- ' . $detail : '') . "\n";
}

function skip($label, $detail)
{
    echo '[SKIP] ' . $label . ' -- ' . $detail . "\n";
}

function denied(PDO $pdo, $sql)
{
    try {
        $pdo->query($sql)->fetchAll();
        return [false, 'query succeeded but should have been refused'];
    } catch (PDOException $e) {
        $code = isset($e->errorInfo[1]) ? (int) $e->errorInfo[1] : 0;
        return [in_array($code, [1142, 1143, 1044, 1045, 1227], true), 'error ' . $code . ': ' . (isset($e->errorInfo[2]) ? $e->errorInfo[2] : $e->getMessage())];
    }
}

function split_table($name, $defaultDb)
{
    $parts = explode('.', $name);
    return count($parts) === 2 ? [$defaultDb, $parts[0], $parts[1]] : [$defaultDb, $parts[0], null];
}

function quote_ident($name)
{
    return '`' . str_replace('`', '``', $name) . '`';
}

try {
    $config = mcp_config();
    check(true, 'config.php loaded');
} catch (Exception $e) {
    check(false, 'config.php loaded', $e->getMessage());
    exit(1);
}

$probes = array_merge(
    ['hidden_columns' => [], 'blocked_tables' => [], 'write_probe_table' => ''],
    is_array($config['selftest']) ? $config['selftest'] : []
);

check(strlen($config['api_key']) >= 32 && strpos($config['api_key'], 'PASTE') === false, 'api_key is set (32+ characters)');
check(count($config['allowed_cidrs']) > 0, 'IP allowlist is set', implode(', ', $config['allowed_cidrs']));
check(!empty($config['require_https']), 'plain HTTP is refused (require_https)');
check(count($config['databases']) > 0, 'databases configured', implode(', ', $config['databases']));

$logDir = dirname($config['log_file']);
if (!is_dir($logDir)) {
    @mkdir($logDir, 0700, true);
}
check(is_dir($logDir) && is_writable($logDir), 'log folder is writable', $logDir);

foreach ($config['databases'] as $db) {
    try {
        $pdo = mcp_pdo($db);
        $count = (int) $pdo->query('SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()')->fetchColumn();
        check($count > 0, 'connect to ' . $db, $count . ' tables visible');
    } catch (Exception $e) {
        check(false, 'connect to ' . $db, $e->getMessage());
    }
}

$db = $config['default_database'];
try {
    $pdo = mcp_pdo($db);
} catch (Exception $e) {
    echo "Cannot continue without a connection to $db.\n";
    exit(1);
}

$grants = $pdo->query('SHOW GRANTS FOR CURRENT_USER()')->fetchAll(PDO::FETCH_COLUMN);
$bad = [];
foreach ($grants as $line) {
    if (preg_match('/^GRANT\s+(.+?)\s+ON\s/i', $line, $m)) {
        $privileges = preg_replace('/\([^)]*\)/', '', $m[1]);
        foreach (explode(',', $privileges) as $privilege) {
            $privilege = strtoupper(trim($privilege));
            if ($privilege !== 'SELECT' && $privilege !== 'USAGE') {
                $bad[] = $privilege;
            }
        }
    }
}
check(count($bad) === 0, 'account has SELECT only', count($bad) ? 'found: ' . implode(', ', array_unique($bad)) : count($grants) . ' grant lines');

$starChecked = [];
foreach ($probes['hidden_columns'] as $probe) {
    list($probeDb, $table, $column) = split_table($probe, $db);
    if ($column === null) {
        skip('hidden column ' . $probe, 'write it as table.column');
        continue;
    }
    list($ok, $detail) = denied($pdo, 'SELECT ' . quote_ident($column) . ' FROM ' . quote_ident($table) . ' LIMIT 1');
    check($ok, $table . '.' . $column . ' is hidden', $detail);
    if (!isset($starChecked[$table])) {
        $starChecked[$table] = true;
        list($ok, $detail) = denied($pdo, 'SELECT * FROM ' . quote_ident($table) . ' LIMIT 1');
        check($ok, 'SELECT * on ' . $table . ' is refused', $detail);
    }
}
if (count($probes['hidden_columns']) === 0) {
    skip('hidden columns', "add table.column entries to config 'selftest' => ['hidden_columns' => [...]]");
}

foreach ($probes['blocked_tables'] as $table) {
    list($ok, $detail) = denied($pdo, 'SELECT 1 FROM ' . quote_ident($table) . ' LIMIT 1');
    check($ok, $table . ' table is blocked', $detail);
}

$writeTable = (string) $probes['write_probe_table'];
if ($writeTable === '') {
    $writeTable = (string) $pdo->query('SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = \'BASE TABLE\' ORDER BY TABLE_NAME LIMIT 1')->fetchColumn();
}
if ($writeTable !== '') {
    try {
        $raw = new PDO(
            $config['db_socket'] !== ''
                ? 'mysql:unix_socket=' . $config['db_socket'] . ';dbname=' . $db
                : 'mysql:host=' . $config['db_host'] . ';port=' . (int) $config['db_port'] . ';dbname=' . $db,
            $config['db_user'],
            $config['db_password'],
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
        );
        list($ok, $detail) = denied($raw, 'DELETE FROM ' . quote_ident($writeTable) . ' WHERE 1 = 0');
        check($ok, 'writes are refused by the database (' . $writeTable . ')', $detail);
    } catch (Exception $e) {
        check(false, 'writes are refused by the database', $e->getMessage());
    }
} else {
    skip('write probe', 'no visible table to probe');
}

$result = mcp_call_tool('run_query', ['sql' => 'DELETE FROM t WHERE 1 = 0'], 'selftest');
check($result['isError'] === true, 'tool rejects non-read statements');

$result = mcp_call_tool('list_tables', ['database' => $db], 'selftest');
check($result['isError'] === false, 'tool list_tables works');

echo "\n" . ($failures === 0 ? 'All checks passed.' : $failures . ' check(s) failed.') . "\n";
exit($failures === 0 ? 0 : 1);
