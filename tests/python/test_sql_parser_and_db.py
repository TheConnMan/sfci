"""Tests for sql_parser.py: SQL table parser, SQLite dynamic factory, and PG hooks/catalog."""
from __future__ import annotations

import asyncio
import sqlite3
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src" / "adapters" / "python"))

from sfci_py.sql_parser import (
    PgCatalogMetadata,
    clear_pg_catalog_cache,
    install_pg_hooks,
    install_sqlite_hooks,
    make_sfci_sqlite_connection_class,
    parse_sql,
    try_hook_pg_module,
    uninstall_pg_hooks,
    uninstall_sqlite_hooks,
)


class TestSqlParser:
    def test_select_joins_subqueries_and_ctes(self) -> None:
        sql = """
        -- leading comment
        WITH active_users AS (
            SELECT id, org_id FROM public.users WHERE deleted_at IS NULL
        ),
        /* nested /* block */ comment */
        recent_orders AS (
            SELECT user_id, total FROM orders WHERE created_at > NOW()
        )
        SELECT au.id, COUNT(ro.total), COALESCE(o.name, 'none')
        FROM active_users au
        LEFT OUTER JOIN recent_orders ro ON ro.user_id = au.id
        INNER JOIN orgs o ON o.id = au.org_id
        WHERE au.id IN (SELECT user_id FROM vip_members WHERE tier = 'gold')
        """
        res = parse_sql(sql)
        assert not res.wildcard_read
        assert not res.wildcard_write
        # CTE names active_users / recent_orders must NOT appear as real tables
        assert res.all_read_tables == {"users", "orders", "orgs", "vip_members"}
        assert res.all_write_tables == set()

    def test_insert_update_delete_and_modifying_cte(self) -> None:
        res_ins = parse_sql("INSERT INTO audit_log (user_id) SELECT id FROM accounts WHERE active = true")
        assert res_ins.all_write_tables == {"audit_log"}
        assert res_ins.all_read_tables == {"accounts"}

        res_upd = parse_sql("UPDATE invoices i SET status = 'paid' FROM payments p WHERE p.inv_id = i.id")
        assert res_upd.all_write_tables == {"invoices"}
        assert res_upd.all_read_tables == {"invoices", "payments"}

        res_del = parse_sql("DELETE FROM sessions USING expired_tokens et WHERE sessions.id = et.sid")
        assert res_del.all_write_tables == {"sessions"}
        assert res_del.all_read_tables == {"sessions", "expired_tokens"}

        res_cte = parse_sql("WITH moved AS (DELETE FROM staging RETURNING *) INSERT INTO prod SELECT * FROM moved")
        assert res_cte.all_write_tables == {"staging", "prod"}
        assert "moved" not in res_cte.all_read_tables

    def test_fail_open_wildcards_on_ddl_call_do_execute_udf_and_unparseable(self) -> None:
        for risky_sql in [
            "CREATE TABLE foo (id INT)",
            "ALTER TABLE users ADD COLUMN age INT",
            "DROP TABLE users",
            "CALL rebuild_indexes()",
            "DO $$ BEGIN DELETE FROM secrets; END $$;",
            "EXECUTE prepared_stmt(1)",
            "SELECT my_custom_udf(id) FROM users",
            "SELECT * FROM my_schema.table_func(1)",
            "SELECT 'unterminated string",
            "SELECT /* unterminated comment",
        ]:
            res = parse_sql(risky_sql)
            assert "*" in res.all_read_tables, f"expected wildcard read for: {risky_sql}"
            assert "*" in res.all_write_tables, f"expected wildcard write for: {risky_sql}"

    def test_causal_reset_barriers(self) -> None:
        res_drop = parse_sql("DROP SCHEMA IF EXISTS public CASCADE")
        assert ("drop_schema_cascade", ("*",)) in res_drop.resets
        assert "*" in res_drop.all_write_tables

        res_trunc = parse_sql("TRUNCATE TABLE orders, line_items RESTART IDENTITY")
        assert ("truncate", ("line_items", "orders")) in res_trunc.resets
        assert res_trunc.all_write_tables == {"orders", "line_items"}

        res_trunc_cascade = parse_sql("TRUNCATE orders CASCADE")
        assert ("truncate", ("*",)) in res_trunc_cascade.resets
        assert "*" in res_trunc_cascade.all_write_tables


class TestSqliteDynamicFactory:
    def test_view_cte_subquery_trigger_and_custom_factory_chaining(self, tmp_path: Path) -> None:
        events: list[tuple[str, str, list[str], str | None]] = []

        def on_db(db_id: str, op: str, tables: list[str], reset_kind: str | None) -> None:
            events.append((db_id, op, tables, reset_kind))

        class CustomConn(sqlite3.Connection):
            custom_flag = True

        # Memoization check
        cls1 = make_sfci_sqlite_connection_class(CustomConn)
        cls2 = make_sfci_sqlite_connection_class(CustomConn)
        assert cls1 is cls2

        install_sqlite_hooks(on_db)
        try:
            db_file = tmp_path / "app.db"
            conn = sqlite3.connect(str(db_file), factory=CustomConn)
            assert isinstance(conn, CustomConn)
            assert conn.custom_flag is True

            conn.executescript(
                """
                CREATE TABLE users (id INT, name TEXT);
                CREATE TABLE audit_log (msg TEXT);
                CREATE VIEW active_users AS SELECT id, name FROM users;
                CREATE TRIGGER tr_users AFTER INSERT ON users BEGIN
                    INSERT INTO audit_log(msg) VALUES ('inserted');
                END;
                """
            )
            events.clear()

            # Trigger write on users must record both users and audit_log writes
            conn.execute("INSERT INTO users VALUES (1, 'alice')")
            writes = {t for _, op, tbls, _ in events if op == "write" for t in tbls}
            assert "users" in writes
            assert "audit_log" in writes

            events.clear()
            # View + CTE + subquery read must resolve underlying table 'users'
            rows = conn.execute(
                "WITH cte AS (SELECT id FROM active_users) "
                "SELECT * FROM cte WHERE id IN (SELECT id FROM users)"
            ).fetchall()
            assert rows == [(1,)]
            reads = {t for _, op, tbls, _ in events if op == "read" for t in tbls}
            assert "users" in reads

            # User set_authorizer chaining: SQLITE_DENY must be preserved AND sfci must still observe the read!
            events.clear()

            def deny_audit(action: int, arg1: str | None, arg2: str | None, db: str | None, src: str | None) -> int:
                if arg1 == "audit_log":
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK

            conn.set_authorizer(deny_audit)
            with pytest.raises(sqlite3.DatabaseError):
                conn.execute("SELECT msg FROM audit_log").fetchall()
            reads_after_deny = {t for _, op, tbls, _ in events if op == "read" for t in tbls}
            assert "audit_log" in reads_after_deny
            conn.close()
        finally:
            uninstall_sqlite_hooks()


class TestPgHooksAndCatalog:
    def test_pg_catalog_expansion_views_triggers_and_fk_cascades(self) -> None:
        clear_pg_catalog_cache()
        meta = PgCatalogMetadata(
            view_deps={"active_orders": {"orders", "customers"}},
            trigger_tables={"users": {"*"}},
            fk_cascade_children={"orgs": {"projects"}},
            fk_parents={"projects": {"orgs"}},
        )
        reads, wc_r = meta.expand_reads({"active_orders"})
        assert not wc_r
        assert reads == {"active_orders", "orders", "customers"}

        writes, extra_r, wc_w = meta.expand_writes({"orgs"})
        assert not wc_w
        assert writes == {"orgs", "projects"}
        assert "orgs" in extra_r

        _, _, wc_trig = meta.expand_writes({"users"})
        assert wc_trig is True

    def test_psycopg2_and_asyncpg_hooks_emit_db_and_socket_events(self) -> None:
        clear_pg_catalog_cache()
        db_events: list[tuple[str, str, list[str], str | None]] = []
        sock_events: list[tuple[str, int, bool, str | None]] = []

        # Build lightweight fake psycopg2 & asyncpg modules in sys.modules
        class FakePg2Cursor:
            def __init__(self) -> None:
                self._last = ""

            def execute(self, sql: str, *args: object, **kwargs: object) -> None:
                self._last = sql

            def fetchall(self) -> list[tuple[str, ...]]:
                if "pg_views" in self._last:
                    return [("public", "v_items", "SELECT id FROM items")]
                return []

            def close(self) -> None:
                pass

            def __enter__(self) -> FakePg2Cursor:
                return self

            def __exit__(self, *args: object) -> None:
                pass

        class FakePg2Conn:
            def get_dsn_parameters(self) -> dict[str, str]:
                return {"host": "127.0.0.1", "port": "5432", "dbname": "appdb"}

            def cursor(self) -> FakePg2Cursor:
                return FakePg2Cursor()

        fake_pg2 = types.ModuleType("psycopg2")
        fake_pg2.connect = lambda *a, **kw: FakePg2Conn()  # type: ignore[attr-defined]

        class FakeAsyncpgConn:
            _addr = ("127.0.0.1", 5433)
            _params = types.SimpleNamespace(database="asyncdb")

            async def fetch(self, sql: str, *args: object) -> list[tuple[str, ...]]:
                if "pg_views" in sql or "pg_trigger" in sql or "referential_constraints" in sql:
                    return []
                return []

            async def execute(self, sql: str, *args: object) -> str:
                return "OK"

        fake_asyncpg = types.ModuleType("asyncpg")
        fake_asyncpg.Connection = FakeAsyncpgConn  # type: ignore[attr-defined]

        async def _fake_aconnect(*a: object, **kw: object) -> FakeAsyncpgConn:
            return FakeAsyncpgConn()

        fake_asyncpg.connect = _fake_aconnect  # type: ignore[attr-defined]

        old_pg2 = sys.modules.get("psycopg2")
        old_apg = sys.modules.get("asyncpg")
        sys.modules["psycopg2"] = fake_pg2
        sys.modules["asyncpg"] = fake_asyncpg

        install_pg_hooks(
            lambda db_id, op, tbls, rk: db_events.append((db_id, op, tbls, rk)),
            lambda h, p, hooked, db_id: sock_events.append((h, p, hooked, db_id)),
        )
        try:
            try_hook_pg_module("psycopg2", fake_pg2)
            try_hook_pg_module("asyncpg", fake_asyncpg)

            conn = fake_pg2.connect()
            cur = conn.cursor()
            cur.execute("SELECT * FROM v_items")
            cur.execute("DROP SCHEMA public CASCADE")

            assert ("127.0.0.1", 5432, True, "pg:127.0.0.1:5432/appdb") in sock_events
            assert any(op == "read" and "items" in tbls for _, op, tbls, _ in db_events)
            assert any(op == "reset" and rk == "drop_schema_cascade" for _, op, _, rk in db_events)

            async def _run_async() -> None:
                aconn = await fake_asyncpg.connect()
                await aconn.execute("INSERT INTO events (name) VALUES ('click')")

            asyncio.run(_run_async())
            assert ("127.0.0.1", 5433, True, "pg:127.0.0.1:5433/asyncdb") in sock_events
            assert any(
                db_id == "pg:127.0.0.1:5433/asyncdb" and op == "write" and tbls == ["events"]
                for db_id, op, tbls, _ in db_events
            )
        finally:
            uninstall_pg_hooks()
            if old_pg2 is None:
                sys.modules.pop("psycopg2", None)
            else:
                sys.modules["psycopg2"] = old_pg2
            if old_apg is None:
                sys.modules.pop("asyncpg", None)
            else:
                sys.modules["asyncpg"] = old_apg

    def test_psycopg3_and_psycopg_pool_hooks(self) -> None:
        clear_pg_catalog_cache()
        db_events: list[tuple[str, str, list[str], str | None]] = []
        sock_events: list[tuple[str, int, bool, str | None]] = []

        class FakePg3Cursor:
            def __init__(self, conn: Any) -> None:
                self.connection = conn
                self._last = ""

            def execute(self, sql: str, *args: object, **kwargs: object) -> None:
                self._last = sql

            def fetchall(self) -> list[tuple[str, ...]]:
                return []

            def close(self) -> None:
                pass

        class FakePg3Conn:
            info = types.SimpleNamespace(host="127.0.0.1", port=5434, dbname="pg3db")

            @classmethod
            def connect(cls, *a: object, **kw: object) -> FakePg3Conn:
                return cls()

            def cursor(self) -> FakePg3Cursor:
                return FakePg3Cursor(self)

        fake_pg3 = types.ModuleType("psycopg")
        fake_pg3.Connection = FakePg3Conn  # type: ignore[attr-defined]
        fake_pg3.Cursor = FakePg3Cursor  # type: ignore[attr-defined]
        fake_pool = types.ModuleType("psycopg_pool")

        old_pg3 = sys.modules.get("psycopg")
        old_pool = sys.modules.get("psycopg_pool")
        sys.modules["psycopg"] = fake_pg3
        sys.modules["psycopg_pool"] = fake_pool

        install_pg_hooks(
            lambda db_id, op, tbls, rk: db_events.append((db_id, op, tbls, rk)),
            lambda h, p, hooked, db_id: sock_events.append((h, p, hooked, db_id)),
        )
        try:
            try_hook_pg_module("psycopg_pool", fake_pool)
            conn = fake_pg3.Connection.connect()
            cur = conn.cursor()
            cur.execute("UPDATE accounts SET balance = balance - 10 WHERE id = 1")

            assert ("127.0.0.1", 5434, True, "pg:127.0.0.1:5434/pg3db") in sock_events
            assert any(
                db_id == "pg:127.0.0.1:5434/pg3db" and op == "write" and tbls == ["accounts"]
                for db_id, op, tbls, _ in db_events
            )
        finally:
            uninstall_pg_hooks()
            if old_pg3 is None:
                sys.modules.pop("psycopg", None)
            else:
                sys.modules["psycopg"] = old_pg3
            if old_pool is None:
                sys.modules.pop("psycopg_pool", None)
            else:
                sys.modules["psycopg_pool"] = old_pool
