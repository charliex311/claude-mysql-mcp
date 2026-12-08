-- Read-only account for the MCP server (MariaDB 10.3+).
-- Run as a database admin account that has CREATE USER and GRANT OPTION
-- (on Plesk: Tools & Settings > Database Servers > phpMyAdmin).
-- Re-runnable: it removes the account's grants and grants again from the current schema.
-- Grants are always per column, so tables and columns added later stay invisible
-- until you run it again.
-- Names with characters outside [A-Za-z0-9_$] are never granted, and views are
-- granted only when they are SQL SECURITY INVOKER (a DEFINER view could expose
-- hidden columns or blocked tables).
--
-- Edit only the SETTINGS block. Generate the password with: openssl rand -hex 24

-- ===== SETTINGS =====
SET @ro_user      = 'mcp_ro';
SET @ro_host      = 'localhost';
SET @ro_password  = 'CHANGE_ME_DB_PASSWORD';
SET @ro_databases = 'your_database';                 -- comma-separated, no spaces

-- Tables that are never readable
SET @blocked_tables = 'sessions,password_resets,password_reset_tokens,api_tokens,personal_access_tokens,social_logins,failed_jobs,jobs,job_batches,cache,cache_locks';

-- Column names hidden in every table (secrets and customer contact data)
SET @hidden_names = 'password,remember_token,confirmation_token,access_token,refresh_token,token,api_key,apikey,secret,client_secret,two_factor_options,two_factor_phone,two_factor_country_code,payload,ip_address,user_agent,email,e_mail,phone,phone_number,mobile,telefon,first_name,last_name,firstname,lastname,street,street_address,address,delivery_address,billing_address,shipping_address,birthday,customer_name,customer_email,customer_phone,contact_name,contact_email,contact_phone,recipient_name';

-- Extra table.column pairs to hide for your schema (lower case, comma-separated)
-- e.g. 'customers.full_name,orders.delivery_note'
SET @hidden_columns = '';
-- ===== END SETTINGS =====

SET @ro_account = CONCAT(QUOTE(@ro_user), '@', QUOTE(@ro_host));

EXECUTE IMMEDIATE CONCAT('CREATE USER IF NOT EXISTS ', @ro_account, ' IDENTIFIED BY ', QUOTE(@ro_password));
EXECUTE IMMEDIATE CONCAT('ALTER USER ', @ro_account, ' IDENTIFIED BY ', QUOTE(@ro_password), ' WITH MAX_USER_CONNECTIONS 5 MAX_STATEMENT_TIME 30');
EXECUTE IMMEDIATE CONCAT('REVOKE ALL PRIVILEGES, GRANT OPTION FROM ', @ro_account);

DELIMITER $$
BEGIN NOT ATOMIC
    DECLARE v_cols TEXT DEFAULT NULL;

    FOR t IN (
        SELECT tb.TABLE_SCHEMA AS s, tb.TABLE_NAME AS n
        FROM information_schema.TABLES tb
        LEFT JOIN information_schema.VIEWS vw
               ON vw.TABLE_SCHEMA = tb.TABLE_SCHEMA AND vw.TABLE_NAME = tb.TABLE_NAME
        WHERE FIND_IN_SET(CONVERT(tb.TABLE_SCHEMA USING utf8mb4), CONVERT(@ro_databases USING utf8mb4)) > 0
          AND (tb.TABLE_TYPE = 'BASE TABLE' OR (tb.TABLE_TYPE = 'VIEW' AND vw.SECURITY_TYPE = 'INVOKER'))
          AND tb.TABLE_SCHEMA REGEXP '^[A-Za-z0-9_$]+$'
          AND tb.TABLE_NAME REGEXP '^[A-Za-z0-9_$]+$'
        ORDER BY tb.TABLE_SCHEMA, tb.TABLE_NAME
    ) DO
        IF FIND_IN_SET(LOWER(CONVERT(t.n USING utf8mb4)), LOWER(CONVERT(@blocked_tables USING utf8mb4))) = 0
           AND t.n NOT LIKE 'oauth\_%'
           AND t.n NOT LIKE 'telescope\_%' THEN

            SELECT GROUP_CONCAT(
                       CASE
                           WHEN COLUMN_NAME REGEXP '^[A-Za-z0-9_$]+$'
                            AND FIND_IN_SET(LOWER(CONVERT(COLUMN_NAME USING utf8mb4)), LOWER(CONVERT(@hidden_names USING utf8mb4))) = 0
                            AND FIND_IN_SET(LOWER(CONVERT(CONCAT(TABLE_NAME, '.', COLUMN_NAME) USING utf8mb4)), LOWER(CONVERT(@hidden_columns USING utf8mb4))) = 0
                           THEN CONCAT('`', COLUMN_NAME, '`')
                       END
                       ORDER BY ORDINAL_POSITION SEPARATOR ', '
                   )
            INTO v_cols
            FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA = t.s AND TABLE_NAME = t.n;

            IF v_cols IS NOT NULL THEN
                EXECUTE IMMEDIATE CONCAT('GRANT SELECT (', v_cols, ') ON `', t.s, '`.`', t.n, '` TO ', @ro_account);
            END IF;
        END IF;
    END FOR;
END$$
DELIMITER ;

-- Summary
SELECT 'tables readable' AS what, COUNT(DISTINCT TABLE_SCHEMA, TABLE_NAME) AS total
FROM information_schema.COLUMN_PRIVILEGES
WHERE CONVERT(GRANTEE USING utf8mb4) = CONVERT(@ro_account USING utf8mb4)
UNION ALL
SELECT 'tables with hidden columns', COUNT(DISTINCT c.TABLE_SCHEMA, c.TABLE_NAME)
FROM information_schema.COLUMNS c
WHERE EXISTS (
      SELECT 1 FROM information_schema.COLUMN_PRIVILEGES p
      WHERE CONVERT(p.GRANTEE USING utf8mb4) = CONVERT(@ro_account USING utf8mb4)
        AND p.TABLE_SCHEMA = c.TABLE_SCHEMA AND p.TABLE_NAME = c.TABLE_NAME
  )
  AND NOT EXISTS (
      SELECT 1 FROM information_schema.COLUMN_PRIVILEGES p
      WHERE CONVERT(p.GRANTEE USING utf8mb4) = CONVERT(@ro_account USING utf8mb4)
        AND p.TABLE_SCHEMA = c.TABLE_SCHEMA AND p.TABLE_NAME = c.TABLE_NAME AND p.COLUMN_NAME = c.COLUMN_NAME
  )
UNION ALL
SELECT 'columns hidden', COUNT(*)
FROM information_schema.COLUMNS c
WHERE EXISTS (
      SELECT 1 FROM information_schema.COLUMN_PRIVILEGES p
      WHERE CONVERT(p.GRANTEE USING utf8mb4) = CONVERT(@ro_account USING utf8mb4)
        AND p.TABLE_SCHEMA = c.TABLE_SCHEMA AND p.TABLE_NAME = c.TABLE_NAME
  )
  AND NOT EXISTS (
      SELECT 1 FROM information_schema.COLUMN_PRIVILEGES p
      WHERE CONVERT(p.GRANTEE USING utf8mb4) = CONVERT(@ro_account USING utf8mb4)
        AND p.TABLE_SCHEMA = c.TABLE_SCHEMA AND p.TABLE_NAME = c.TABLE_NAME AND p.COLUMN_NAME = c.COLUMN_NAME
  )
UNION ALL
SELECT 'tables not readable', COUNT(*)
FROM information_schema.TABLES t
WHERE FIND_IN_SET(CONVERT(t.TABLE_SCHEMA USING utf8mb4), CONVERT(@ro_databases USING utf8mb4)) > 0
  AND NOT EXISTS (
      SELECT 1 FROM information_schema.COLUMN_PRIVILEGES p
      WHERE CONVERT(p.GRANTEE USING utf8mb4) = CONVERT(@ro_account USING utf8mb4)
        AND p.TABLE_SCHEMA = t.TABLE_SCHEMA AND p.TABLE_NAME = t.TABLE_NAME
  );
