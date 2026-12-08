# claude-mysql-mcp

A small, read-only MySQL / MariaDB MCP server in plain PHP, meant to be added to Claude as a **custom connector**. It lets Claude inspect a database — list tables, describe them, run `SELECT` queries — without being able to change anything.

It runs as an ordinary PHP site (shared hosting, Plesk, cPanel, any PHP-FPM setup): no daemon, no Docker, no Composer, no root.

## Features

- **Three tools:**
  - `list_tables`
  - `describe_table`
  - `run_query`: one `SELECT` / `WITH` / `SHOW` / `DESCRIBE` / `EXPLAIN` per call
- **Transport:** stateless MCP Streamable HTTP with JSON responses.
- **Limits:** statement time limit, row cap and response-size cap.
- **Audit log:** one JSON line per call, with IP and user agent.
- **Self-test:** a CLI script that proves the account is read-only and that hidden data stays hidden.
- **Grants script (MariaDB):** creates a `SELECT`-only account with per-column grants. It removes secrets and personal-data columns by name, and can block whole tables.

## Security model

Requests have to get past every layer, in this order:

| # | Layer | Effect |
|---|---|---|
| 1 | **IP allowlist** (required) | Only Anthropic's outbound IP ranges get past the first check. Everyone else gets 403 before the key or the database is touched. |
| 2 | **HTTPS only** | Plain-HTTP requests are refused, so the key never travels unencrypted. HSTS header is sent. |
| 3 | **Bearer key** | 32+ random bytes, compared in constant time. Claude stores it encrypted. |
| 4 | **Statement filter** | Only read statements. Multi-statements, locking reads, `INTO OUTFILE`, `SLEEP` and `BENCHMARK` are refused. |
| 5 | **Database grants** | The account has `SELECT` only, granted per column. Hidden columns and blocked tables are enforced by the database itself, so a bug in the PHP still can't write or reveal them. |
| 6 | **Limits** | Per-statement time limit, max 5 connections (set by the grants script), row and size caps. |

### "Claude only": what is and isn't enforced

- **Only Claude can reach it.** Layer 1 enforces this.
- **Only *your* Claude:** this rests on the key. Anthropic's IP ranges are shared by all connector traffic, so anyone who has your key could add the server to their own Claude account. Keep the key in two places only: `config.php` and the connector settings.
- **Leaked key:** change `api_key` in `config.php`. Calls with the old key fail within seconds.
- **No account identity:** with an API key, the server can't tell which Claude account is calling. Per-account sign-in would need OAuth.

### What it does not protect

- **Free text and JSON.** Columns like notes, logs and metadata can contain personal data. Hide them explicitly if needed.
- **Query results.** Everything a query returns goes into the chat. Make sure that's acceptable for your data (GDPR etc.).
- **Text stored in the database.** Text written by users could contain instructions aimed at an AI. The account is read-only, so such text can't change anything.

## Requirements

- **PHP:** 7.4+ with `pdo_mysql`.
- **Database:**
  - The server targets MySQL 5.7+ and MariaDB 10.x.
  - `sql/create_readonly_user.sql` needs **MariaDB 10.3+**. On MySQL, create a `SELECT`-only account by hand.
  - Only tested on MariaDB so far.
- **Hostname:** a public one with a valid certificate on port **443**, for example `mcp.example.com`.
- **Database admin access:** an account with `CREATE USER` and `GRANT OPTION`, to run the grants script once.

## Layout

```
claude-mysql-mcp/
├── public/                  <- web document root
│   ├── index.php
│   └── .htaccess            <- passes the Authorization header to PHP-FPM
├── src/server.php           <- the server
├── sql/create_readonly_user.sql
├── config.example.php       <- copy to config.php (ignored by git)
├── selftest.php
└── storage/                 <- audit log (ignored by git)
```

Only `public/` is web-reachable. `config.php`, `src/`, `storage/` and `.git/` sit outside it.

## Setup

### 1. Generate two secrets

```bash
openssl rand -hex 32   # API key for the connector
openssl rand -hex 24   # password for the read-only database user
```

### 2. Hostname and HTTPS

Create a (sub)domain whose **document root is the `public/` folder**, with a valid certificate (Let's Encrypt is fine).

- **Plesk:**
  1. Go to Websites & Domains → Add Subdomain, and set the document root to `mcp.example.com/public`.
  2. Under PHP, choose 7.4+ (FPM).
  3. Under SSL/TLS Certificates, install a Let's Encrypt certificate.
  4. Under **Web Application Firewall**, set the mode to **Off** for this subdomain only. Requests contain SQL text, which ModSecurity blocks as "SQL injection".
- **Other hosts:** use whatever web application firewall settings they offer, with the same rule: turn it off for this hostname only.

### 3. Deploy the code

```bash
D=/var/www/vhosts/example.com/mcp.example.com     # your subdomain folder
cd $D
ls -la public                                      # remove the host's default page (index.html etc.)
git init -b main
git remote add origin https://github.com/charliex311/claude-mysql-mcp.git
git pull origin main
chmod 700 storage
```

`public/` must contain only `index.php` and `.htaccess`. A default `index.html` would be served instead of `index.php`.

To update later, run `git pull` in the same folder. `config.php` and `storage/` are never touched.

### 4. Create the read-only database user

1. Edit the **SETTINGS** block in `sql/create_readonly_user.sql`:
   - `@ro_password`: the DB password from step 1.
   - `@ro_databases`: your database name(s), comma-separated.
   - `@hidden_columns`: extra `table.column` pairs to hide for your schema.
   - Common secret and personal-data column names are already hidden in every table. Session and token tables are blocked.
2. Run the whole file as a database admin. In phpMyAdmin, paste it into the SQL tab; Plesk's server-level phpMyAdmin is under Tools & Settings → Database Servers.

The result is a summary: tables readable, tables with hidden columns, columns hidden, tables not readable.

How the script decides what to grant:

- **Always per column.** Tables and columns added later stay invisible until you run the script again. `SELECT *` on a table that has gained a new column is refused until then.
- **Names with characters outside `[A-Za-z0-9_$]` are never granted.** A crafted table or column name can't rewrite the generated `GRANT` statements, even though the script runs as admin.
- **Views only if `SQL SECURITY INVOKER`.** A `DEFINER` view runs with its creator's rights and could expose hidden columns or blocked tables, so it is never granted. An `INVOKER` view that touches a hidden column can't be used at all.

**Re-run it after schema changes.**

### 5. Configure

```bash
cp config.example.php config.php && chmod 600 config.php
```

Fill in `api_key` and `db_password`, and set `databases` and the `selftest` probes. See the configuration reference below.

### 6. Self-test (on the server)

```bash
php selftest.php        # on Plesk: /opt/plesk/php/8.3/bin/php selftest.php
```

Every line must say `[PASS]`.

- **What it proves:** the account is `SELECT`-only, writes are refused, each configured hidden column and blocked table is refused, and `SELECT *` on those tables fails.
- **Safe on production:** the write probe uses `WHERE 1 = 0`, and the database refuses it anyway.

### 7. IP sanity check (from your own computer)

```bash
curl -s -X POST https://mcp.example.com/ -d '{}'
```

Expected: `{"error":"forbidden","your_ip":"<your public IP>"}`.

- **Shows your own IP:** good, the IP allowlist works.
- **Shows the server's own IP or 127.0.0.1:** your web server isn't passing the real client IP to PHP, so the allowlist can't work. Fix that before going further.

### 8. Optional: second IP lock in Apache

When PHP is served through Apache, add this to the site's HTTPS-only Apache directives. On Plesk that's Apache & nginx Settings → Additional directives for HTTPS. Using the HTTPS field only keeps certificate renewals over HTTP working.

```apache
<Location />
    Require ip 160.79.104.0/21 153.61.208.0/20
</Location>
```

### 9. Add the connector in Claude

1. Go to **Customize → Connectors → Add → Custom → Web**.
2. Fill in the form:
   - **Name:** anything, e.g. `Database (read-only)`.
   - **URL:** `https://mcp.example.com/`
   - **Sign-in method:** **API key**, Send as **Authorization: Bearer**, then paste the API key.
3. Enable the connector in a chat.

## Tools

| Tool | Arguments | Returns |
|---|---|---|
| `list_tables` | `database?`, `filter?` (SQL LIKE) | visible tables with approximate row counts and comments |
| `describe_table` | `database?`, `table` | visible columns (type, null, key, default, comment) and indexes |
| `run_query` | `sql`, `database?`, `max_rows?` | `columns`, `rows`, `row_count`, `truncated`, `elapsed_ms` |

All tools are annotated `readOnlyHint: true`.

## Configuration reference

| Key | Default | Meaning |
|---|---|---|
| `server_name` | `mysql-readonly` | Name shown to the client |
| `instructions_extra` | `''` | Extra hints for the model, e.g. indexed columns |
| `api_key` | — | Bearer key, 32+ characters (64 hex recommended) |
| `allowed_cidrs` | Anthropic ranges | Required; empty list = server refuses to run |
| `require_https` | `true` | Refuse plain-HTTP requests |
| `db_host` / `db_port` / `db_socket` | `localhost` / `3306` / `''` | Connection; `localhost` uses the default socket |
| `db_user` / `db_password` | — | The read-only account |
| `databases` | — | Allowed databases; first is the default |
| `statement_timeout_seconds` | `25` | Per statement (`max_statement_time` / `max_execution_time`) |
| `default_rows` / `max_rows` | `200` / `2000` | Row cap per call |
| `max_cell_chars` | `4000` | Long values are truncated |
| `max_response_bytes` | `600000` | Response size cap |
| `log_file` | `storage/queries.log` | Audit log; `''` disables |
| `selftest` | — | `hidden_columns`, `blocked_tables`, `write_probe_table` for `selftest.php` |

## Troubleshooting

- **Unauthorized although the key is right.** Look in `storage/queries.log` for `auth_failed` lines from Anthropic IPs. Those mean the `Authorization` header isn't reaching PHP.
  - Keep `public/.htaccess` in place.
  - On Plesk, switch PHP to **FPM application served by nginx**.
- **HTML 403 page instead of JSON.** A web application firewall is blocking the SQL in the request body.
- **`https_required`.** The server didn't detect HTTPS. Check that your proxy sets `HTTPS=on` for PHP.
- **Turning it off.** Rename `config.php`, and every call fails with `server_not_configured`. To remove the database account, run `DROP USER 'mcp_ro'@'localhost';`.

## License

MIT — see [LICENSE](LICENSE).
