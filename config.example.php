<?php
// Copy to config.php (one level above public/) and fill in the values.
// Keep config.php out of public/ and chmod 600. config.php is ignored by git.

return [
    // Name shown to the MCP client
    'server_name' => 'mysql-readonly',

    // Optional hints for the model about your schema, e.g. which columns are indexed
    'instructions_extra' => '',

    // Generate with: openssl rand -hex 32
    'api_key' => 'PASTE_64_HEX_CHARS_HERE',

    // Required: the server refuses to run with an empty list.
    // Anthropic's outbound ranges: https://platform.claude.com/docs/en/api/ip-addresses
    'allowed_cidrs' => [
        '160.79.104.0/21',
        '153.61.208.0/20',
    ],

    // Refuse plain-HTTP requests so the key never travels unencrypted
    'require_https' => true,

    // Read-only account created by sql/create_readonly_user.sql
    'db_host' => 'localhost',
    'db_port' => 3306,
    'db_socket' => '',
    'db_user' => 'mcp_ro',
    'db_password' => 'PASTE_THE_DB_PASSWORD_HERE',

    // Databases the tools may use; the first one is the default
    'databases' => ['your_database'],

    // Limits
    'statement_timeout_seconds' => 25,
    'default_rows' => 200,
    'max_rows' => 2000,
    'max_cell_chars' => 4000,
    'max_response_bytes' => 600000,

    // Audit log: one JSON line per call (empty string disables)
    'log_file' => __DIR__ . '/storage/queries.log',

    // Probes for selftest.php (default database). Each must be REFUSED.
    'selftest' => [
        'hidden_columns' => ['users.password'],
        'blocked_tables' => ['sessions'],
        'write_probe_table' => '',
    ],
];
