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
        # Scoped to explicitly named table (never '*' so unrelated tables keep causal links)
        assert ("truncate", ("orders",)) in res_trunc_cascade.resets
        assert "*" in res_trunc_cascade.all_write_tables

        # DROP SCHEMA tmp_x CASCADE must NOT emit a '*' reset barrier
        res_drop_tmp = parse_sql("DROP SCHEMA tmp_x CASCADE")
        assert res_drop_tmp.resets == []
        assert "*" in res_drop_tmp.all_write_tables

    def test_is_distinct_from_select_into_and_table_subquery(self) -> None:
        # Finding #8: IS DISTINCT FROM must not be mistaken for FROM clause
        res_dist = parse_sql("SELECT a IS DISTINCT FROM b FROM t")
        assert res_dist.all_read_tables == {"t"}
        assert res_dist.all_write_tables == set()

        # Finding #8: SELECT INTO must record write target
        res_into = parse_sql("SELECT * INTO newt FROM old")
        assert res_into.all_write_tables == {"newt"}
        assert res_into.all_read_tables == {"old"}

        # Finding #25: TABLE subquery
        res_tbl = parse_sql("SELECT a FROM t WHERE id IN (TABLE ids)")
        assert res_tbl.all_read_tables == {"t", "ids"}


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

            # Findings #5 & #22: repeated SELECT hitting SQLite statement cache still emits dbReads
            conn.set_authorizer(None)
            events.clear()
            conn.execute("SELECT id FROM users").fetchall()
            reads_1 = [tbls for _, op, tbls, _ in events if op == "read" and "users" in tbls]
            events.clear()
            conn.execute("SELECT id FROM users").fetchall()
            reads_2 = [tbls for _, op, tbls, _ in events if op == "read" and "users" in tbls]
            assert len(reads_1) >= 1
            assert len(reads_2) >= 1

            # Finding #6: sqlite3.dbapi2.connect is also hooked
            import sqlite3.dbapi2 as dbapi2

            events.clear()
            conn2 = dbapi2.connect(str(db_file))
            conn2.execute("SELECT id FROM users").fetchall()
            assert any(op == "read" and "users" in tbls for _, op, tbls, _ in events)
            conn2.close()

            # Acceptance fix: positional factory arg (index 5) must NOT raise TypeError
            events.clear()
            conn_pos = sqlite3.connect(str(db_file), 5.0, 0, "", True, CustomConn)
            assert isinstance(conn_pos, CustomConn)
            conn_pos.execute("SELECT id FROM users").fetchall()
            assert any(op == "read" and "users" in tbls for _, op, tbls, _ in events)
            conn_pos.close()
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
            conn.autocommit = True
            cur = conn.cursor()
            cur.execute("SELECT * FROM v_items")
            cur.execute("DROP SCHEMA public CASCADE")

            assert ("127.0.0.1", 5432, True, "pg:127.0.0.1:5432/appdb") in sock_events
            # Finding #11: connect emits 1 socket_event (queries do not inflate socket_event count)
            assert sock_events.count(("127.0.0.1", 5432, True, "pg:127.0.0.1:5432/appdb")) == 1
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

    def test_partial_import_never_latches_pg_hooks_and_copy_and_ctx_exit_work(self) -> None:
        """Acceptance fixes: partial import of psycopg2/asyncpg, psycopg COPY, and with-conn __exit__ flush."""
        clear_pg_catalog_cache()
        db_events: list[tuple[str, str, list[str], str | None]] = []

        # Simulate partial import: psycopg2 module exists WITHOUT .connect yet when submodule imports
        partial_pg2 = types.ModuleType("psycopg2")
        partial_apg = types.ModuleType("asyncpg")
        old_pg2 = sys.modules.get("psycopg2")
        old_apg = sys.modules.get("asyncpg")
        sys.modules["psycopg2"] = partial_pg2
        sys.modules["asyncpg"] = partial_apg

        install_pg_hooks(lambda db_id, op, tbls, rk: db_events.append((db_id, op, tbls, rk)))
        try:
            # First hook call during partial import (connect does NOT exist yet!)
            try_hook_pg_module("psycopg2._psycopg", partial_pg2)
            try_hook_pg_module("asyncpg.protocol", partial_apg)

            # Now connect finishes defining on the modules
            class RealLikeCur:
                def execute(self, sql: str, *a: object) -> None:
                    pass

                def fetchall(self) -> list[tuple[str, ...]]:
                    return []

                def close(self) -> None:
                    pass

            class RealLikeConn:
                autocommit = False

                def get_dsn_parameters(self) -> dict[str, str]:
                    return {"host": "127.0.0.1", "port": "5437", "dbname": "partialdb"}

                def cursor(self) -> RealLikeCur:
                    return RealLikeCur()

                def __enter__(self) -> RealLikeConn:
                    return self

                def __exit__(self, *a: object) -> None:
                    pass

            partial_pg2.connect = lambda *a, **kw: RealLikeConn()  # type: ignore[attr-defined]
            try_hook_pg_module("psycopg2", partial_pg2)

            # Must be hooked now (NOT latched out by the partial import!)
            with partial_pg2.connect() as conn:
                cur = conn.cursor()
                cur.execute("INSERT INTO orders VALUES (7)")
                cur.execute("TRUNCATE orders")
                assert not any(op == "reset" for _, op, _, _ in db_events)
            # Context manager normal __exit__ must flush the TRUNCATE reset barrier!
            assert any(op == "write" and tbls == ["orders"] for _, op, tbls, _ in db_events)
            assert any(op == "reset" and tbls == ["orders"] for _, op, tbls, _ in db_events)

            # psycopg3 Cursor.copy must emit DB events
            class FakeCopyCur:
                def __init__(self, conn: Any) -> None:
                    self.connection = conn

                def copy(self, statement: str) -> str:
                    return statement

                def execute(self, sql: str, *a: object) -> None:
                    pass

                def fetchall(self) -> list[tuple[str, ...]]:
                    return []

                def close(self) -> None:
                    pass

            class FakeCopyConn:
                info = types.SimpleNamespace(host="127.0.0.1", port=5438, dbname="copydb")

                def cursor(self) -> FakeCopyCur:
                    return FakeCopyCur(self)

            fake_pg3 = types.ModuleType("psycopg")
            fake_pg3.Cursor = FakeCopyCur  # type: ignore[attr-defined]
            old_pg3 = sys.modules.get("psycopg")
            sys.modules["psycopg"] = fake_pg3
            try:
                try_hook_pg_module("psycopg", fake_pg3)
                db_events.clear()
                FakeCopyConn().cursor().copy("COPY orders FROM STDIN")
                assert any(op == "write" and "*" in tbls for _, op, tbls, _ in db_events)
            finally:
                if old_pg3 is None:
                    sys.modules.pop("psycopg", None)
                else:
                    sys.modules["psycopg"] = old_pg3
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

    def test_pg_ddl_invalidation_tx_reset_async_guard_and_psycopg2_setattr(self) -> None:
        """Covers Findings #9, #10, #12, #23, #24."""
        clear_pg_catalog_cache()
        db_events: list[tuple[str, str, list[str], str | None]] = []

        # Fake psycopg2 with DDL-created view, autocommit attribute write, and rollback/commit
        views_state: list[tuple[str, str, str]] = []

        class FakePg2Cur:
            def __init__(self) -> None:
                self._last = ""

            def execute(self, sql: str, *a: object, **kw: object) -> None:
                self._last = sql
                if sql.upper().startswith("CREATE VIEW V "):
                    views_state.append(("public", "v", "SELECT * FROM orders"))
                if "DENIED" in sql.upper():
                    raise RuntimeError("permission denied")

            def fetchall(self) -> list[tuple[str, ...]]:
                if "pg_views" in self._last:
                    return list(views_state)
                return []

            def close(self) -> None:
                pass

        class FakePg2RealConn:
            def __init__(self) -> None:
                self.autocommit = False

            def get_dsn_parameters(self) -> dict[str, str]:
                return {"host": "127.0.0.1", "port": "5435", "dbname": "txdb"}

            def cursor(self) -> FakePg2Cur:
                return FakePg2Cur()

            def commit(self) -> None:
                pass

            def rollback(self) -> None:
                pass

        real_conn = FakePg2RealConn()
        fake_pg2 = types.ModuleType("psycopg2")
        fake_pg2.connect = lambda *a, **kw: real_conn  # type: ignore[attr-defined]

        # Fake asyncpg with BOTH fetch() and cursor(query) + slow introspection for concurrent gather
        class FakeAsyncpgDual:
            _addr = ("127.0.0.1", 5436)
            _params = types.SimpleNamespace(database="concurdb")

            def cursor(self, query: str) -> Any:
                raise AssertionError("introspect_pg_catalog_async must call fetch(), not cursor() without SQL")

            async def fetch(self, sql: str, *a: object) -> list[tuple[str, ...]]:
                if "pg_views" in sql:
                    await asyncio.sleep(0.02)
                    return [("public", "v_orders", "SELECT * FROM orders")]
                return []

            async def execute(self, sql: str, *a: object) -> str:
                return "OK"

        fake_apg = types.ModuleType("asyncpg")
        fake_apg.Connection = FakeAsyncpgDual  # type: ignore[attr-defined]

        async def _fake_ac(*a: object, **kw: object) -> FakeAsyncpgDual:
            return FakeAsyncpgDual()

        fake_apg.connect = _fake_ac  # type: ignore[attr-defined]

        old_pg2 = sys.modules.get("psycopg2")
        old_apg = sys.modules.get("asyncpg")
        sys.modules["psycopg2"] = fake_pg2
        sys.modules["asyncpg"] = fake_apg

        install_pg_hooks(lambda db_id, op, tbls, rk: db_events.append((db_id, op, tbls, rk)))
        try:
            try_hook_pg_module("psycopg2", fake_pg2)
            try_hook_pg_module("asyncpg", fake_apg)

            # #12: Attribute writes forward to real connection
            c = fake_pg2.connect()
            c.autocommit = True
            assert real_conn.autocommit is True

            # #9: DDL invalidates cached catalog so newly created view resolves base table 'orders'
            cur = c.cursor()
            cur.execute("CREATE VIEW v AS SELECT * FROM orders")
            db_events.clear()
            cur.execute("SELECT * FROM v")
            assert any(op == "read" and "orders" in tbls for _, op, tbls, _ in db_events)

            # #23: Denied TRUNCATE and rolled-back TRUNCATE emit NO reset; committed TRUNCATE emits reset
            c.autocommit = False
            db_events.clear()
            with pytest.raises(RuntimeError):
                cur.execute("TRUNCATE denied_table")
            assert not any(op == "reset" for _, op, _, _ in db_events)

            cur.execute("TRUNCATE orders")
            assert not any(op == "reset" for _, op, _, _ in db_events)  # not yet committed
            c.rollback()
            assert not any(op == "reset" for _, op, _, _ in db_events)  # discarded on rollback

            cur.execute("TRUNCATE orders")
            c.commit()
            assert any(op == "reset" and tbls == ["orders"] for _, op, tbls, _ in db_events)

            # #10 & #24: Concurrent asyncio.gather with asyncpg (has both fetch & cursor) records BOTH tables
            db_events.clear()

            async def _run_gather() -> None:
                ac = await fake_apg.connect()
                await asyncio.gather(
                    ac.fetch("SELECT * FROM first_t"),
                    ac.execute("INSERT INTO second_t VALUES (1)"),
                )

            asyncio.run(_run_gather())
            assert any(op == "read" and "first_t" in tbls for _, op, tbls, _ in db_events)
            assert any(op == "write" and "second_t" in tbls for _, op, tbls, _ in db_events)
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

    def test_partial_import_never_latches_pg_hooks_and_copy_and_ctx_exit_work(self) -> None:
        """Acceptance fixes: partial import of psycopg2/asyncpg, psycopg COPY, and with-conn __exit__ flush."""
        clear_pg_catalog_cache()
        db_events: list[tuple[str, str, list[str], str | None]] = []

        # Simulate partial import: psycopg2 module exists WITHOUT .connect yet when submodule imports
        partial_pg2 = types.ModuleType("psycopg2")
        partial_apg = types.ModuleType("asyncpg")
        old_pg2 = sys.modules.get("psycopg2")
        old_apg = sys.modules.get("asyncpg")
        sys.modules["psycopg2"] = partial_pg2
        sys.modules["asyncpg"] = partial_apg

        install_pg_hooks(lambda db_id, op, tbls, rk: db_events.append((db_id, op, tbls, rk)))
        try:
            # First hook call during partial import (connect does NOT exist yet!)
            try_hook_pg_module("psycopg2._psycopg", partial_pg2)
            try_hook_pg_module("asyncpg.protocol", partial_apg)

            # Now connect finishes defining on the modules
            class RealLikeCur:
                def execute(self, sql: str, *a: object) -> None:
                    pass

                def fetchall(self) -> list[tuple[str, ...]]:
                    return []

                def close(self) -> None:
                    pass

            class RealLikeConn:
                autocommit = False

                def get_dsn_parameters(self) -> dict[str, str]:
                    return {"host": "127.0.0.1", "port": "5437", "dbname": "partialdb"}

                def cursor(self) -> RealLikeCur:
                    return RealLikeCur()

                def __enter__(self) -> RealLikeConn:
                    return self

                def __exit__(self, *a: object) -> None:
                    pass

            partial_pg2.connect = lambda *a, **kw: RealLikeConn()  # type: ignore[attr-defined]
            try_hook_pg_module("psycopg2", partial_pg2)

            # Must be hooked now (NOT latched out by the partial import!)
            with partial_pg2.connect() as conn:
                cur = conn.cursor()
                cur.execute("INSERT INTO orders VALUES (7)")
                cur.execute("TRUNCATE orders")
                assert not any(op == "reset" for _, op, _, _ in db_events)
            # Context manager normal __exit__ must flush the TRUNCATE reset barrier!
            assert any(op == "write" and tbls == ["orders"] for _, op, tbls, _ in db_events)
            assert any(op == "reset" and tbls == ["orders"] for _, op, tbls, _ in db_events)

            # psycopg3 Cursor.copy must emit DB events
            class FakeCopyCur:
                def __init__(self, conn: Any) -> None:
                    self.connection = conn

                def copy(self, statement: str) -> str:
                    return statement

                def execute(self, sql: str, *a: object) -> None:
                    pass

                def fetchall(self) -> list[tuple[str, ...]]:
                    return []

                def close(self) -> None:
                    pass

            class FakeCopyConn:
                info = types.SimpleNamespace(host="127.0.0.1", port=5438, dbname="copydb")

                def cursor(self) -> FakeCopyCur:
                    return FakeCopyCur(self)

            fake_pg3 = types.ModuleType("psycopg")
            fake_pg3.Cursor = FakeCopyCur  # type: ignore[attr-defined]
            old_pg3 = sys.modules.get("psycopg")
            sys.modules["psycopg"] = fake_pg3
            try:
                try_hook_pg_module("psycopg", fake_pg3)
                db_events.clear()
                FakeCopyConn().cursor().copy("COPY orders FROM STDIN")
                assert any(op == "write" and "*" in tbls for _, op, tbls, _ in db_events)
            finally:
                if old_pg3 is None:
                    sys.modules.pop("psycopg", None)
                else:
                    sys.modules["psycopg"] = old_pg3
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

    def test_asyncpg_readonly_transaction_proxy_and_cursor_hook(self) -> None:
        """Cython asyncpg.Transaction forbids attribute writes; proxy must delegate cleanly."""
        import asyncio
        import types

        db_events: list[tuple[str, str, list[str], str | None]] = []
        socket_events: list[tuple[str, int, bool, str | None]] = []

        class ReadOnlyTx:
            def __init__(self, log: list[str]) -> None:
                object.__setattr__(self, "_log", log)
                object.__setattr__(self, "isolation", "read_committed")

            def __setattr__(self, name: str, value: Any) -> None:
                raise AttributeError(f"'Transaction' object attribute '{name}' is read-only")

            async def __aenter__(self) -> "ReadOnlyTx":
                self._log.append("aenter")
                return self

            async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
                self._log.append("aexit")

            async def start(self) -> None:
                self._log.append("start")

            async def commit(self) -> None:
                self._log.append("commit")

            async def rollback(self) -> None:
                self._log.append("rollback")

        class FakeApgConn:
            _addr = ("127.0.0.1", 5444)
            _params = types.SimpleNamespace(database="apgdb")

            def __init__(self) -> None:
                self.tx_log: list[str] = []

            def transaction(self) -> ReadOnlyTx:
                return ReadOnlyTx(self.tx_log)

            def cursor(self, query: str) -> str:
                return f"cursor:{query}"

        fake_apg = types.ModuleType("asyncpg")
        fake_apg.Connection = FakeApgConn  # type: ignore[attr-defined]
        old_apg = sys.modules.get("asyncpg")
        sys.modules["asyncpg"] = fake_apg
        try:
            install_pg_hooks(
                lambda d, op, t, rk: db_events.append((d, op, t, rk)),
                lambda h, p, hooked, d: socket_events.append((h, p, hooked, d)),
            )
            conn = FakeApgConn()

            async def _run() -> None:
                async with conn.transaction() as tx:
                    assert tx.isolation == "read_committed"
                    assert conn.cursor("SELECT * FROM orders") == "cursor:SELECT * FROM orders"
                tx2 = conn.transaction()
                await tx2.start()
                await tx2.commit()
                tx3 = conn.transaction()
                await tx3.start()
                await tx3.rollback()

            asyncio.run(_run())
            assert conn.tx_log == ["aenter", "aexit", "start", "commit", "start", "rollback"]
            assert any(op == "read" and "orders" in tbls for _, op, tbls, _ in db_events)
        finally:
            uninstall_pg_hooks()
            if old_apg is None:
                sys.modules.pop("asyncpg", None)
            else:
                sys.modules["asyncpg"] = old_apg

    def test_psycopg3_top_level_and_async_connect_emit_socket_events(self) -> None:
        """psycopg.connect is a separate bound method from Connection.connect; both must emit socket_event."""
        import asyncio
        import types

        socket_events: list[tuple[str, int, bool, str | None]] = []

        class FakePg3Conn:
            info = types.SimpleNamespace(host="127.0.0.1", port=5455, dbname="pg3db")

            @classmethod
            def connect(cls, dsn: str = "", **kwargs: Any) -> "FakePg3Conn":
                return cls()

        class FakePg3AsyncConn:
            info = types.SimpleNamespace(host="127.0.0.1", port=5456, dbname="pg3adb")

            @classmethod
            async def connect(cls, dsn: str = "", **kwargs: Any) -> "FakePg3AsyncConn":
                return cls()

        fake_pg3 = types.ModuleType("psycopg")
        fake_pg3.Connection = FakePg3Conn  # type: ignore[attr-defined]
        fake_pg3.AsyncConnection = FakePg3AsyncConn  # type: ignore[attr-defined]
        # Match real psycopg3: module-level connect is a separate bound method object
        fake_pg3.connect = FakePg3Conn.connect  # type: ignore[attr-defined]

        old_pg3 = sys.modules.get("psycopg")
        sys.modules["psycopg"] = fake_pg3
        try:
            install_pg_hooks(
                lambda d, op, t, rk: None,
                lambda h, p, hooked, d: socket_events.append((h, p, hooked, d)),
            )
            fake_pg3.connect("postgresql://127.0.0.1:5455/pg3db")
            FakePg3Conn.connect("postgresql://127.0.0.1:5455/pg3db")
            asyncio.run(FakePg3AsyncConn.connect("postgresql://127.0.0.1:5456/pg3adb"))
            assert socket_events == [
                ("127.0.0.1", 5455, True, "pg:127.0.0.1:5455/pg3db"),
                ("127.0.0.1", 5455, True, "pg:127.0.0.1:5455/pg3db"),
                ("127.0.0.1", 5456, True, "pg:127.0.0.1:5456/pg3adb"),
            ]
        finally:
            uninstall_pg_hooks()
            if old_pg3 is None:
                sys.modules.pop("psycopg", None)
            else:
                sys.modules["psycopg"] = old_pg3
