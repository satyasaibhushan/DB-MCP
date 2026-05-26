from db_mcp import sqlparser
from db_mcp.policy import Allow, Deny, check_read, check_write
from db_mcp.profiles import (
    Permissions,
    PoolConfig,
    Profile,
    ReadPolicy,
    SSHConfig,
    WritePolicy,
)


def make_profile(
    *,
    read_tables=("*",),
    write_allowed=None,
    blocked=("DROP", "ALTER", "CREATE", "TRUNCATE"),
    deny_without_where=("UPDATE", "DELETE"),
) -> Profile:
    return Profile(
        name="t",
        driver="mysql",
        host="h",
        port=3306,
        database="d",
        username="u",
        password_value=None,
        password_env="P",
        ssh=SSHConfig(enabled=False),
        pool=PoolConfig(),
        permissions=Permissions(
            reads=ReadPolicy(allow_tables=read_tables),
            writes=WritePolicy(
                require_user_approval=True,
                deny_without_where=deny_without_where,
                allowed={t: frozenset(ops) for t, ops in (write_allowed or {}).items()},
            ),
            blocked_operations=frozenset(blocked),
        ),
    )


def test_select_count_succeeds():
    p = make_profile()
    decision = check_read(p, sqlparser.parse("SELECT COUNT(*) FROM tool_failures"))
    assert isinstance(decision, Allow)


def test_update_blocked_through_read_path():
    p = make_profile(write_allowed={"tool_failures": ["UPDATE"]})
    decision = check_read(
        p, sqlparser.parse("UPDATE tool_failures SET status='r' WHERE id=1")
    )
    assert isinstance(decision, Deny)


def test_update_with_where_allowed_in_principle():
    p = make_profile(write_allowed={"tool_failures": ["UPDATE"]})
    decision = check_write(
        p, sqlparser.parse("UPDATE tool_failures SET status='r' WHERE id=1")
    )
    assert isinstance(decision, Allow)


def test_update_without_where_rejected():
    p = make_profile(write_allowed={"tool_failures": ["UPDATE"]})
    decision = check_write(p, sqlparser.parse("UPDATE tool_failures SET status='r'"))
    assert isinstance(decision, Deny)
    assert "WHERE" in decision.reason


def test_delete_on_disallowed_table_rejected():
    p = make_profile(write_allowed={"tool_failures": ["UPDATE"]})
    decision = check_write(p, sqlparser.parse("DELETE FROM agent_threads WHERE id=1"))
    assert isinstance(decision, Deny)


def test_drop_always_rejected():
    p = make_profile()
    decision = check_read(p, sqlparser.parse("DROP TABLE tool_failures"))
    assert isinstance(decision, Deny)


def test_insert_select_rejected():
    p = make_profile(write_allowed={"t": ["INSERT"], "s": ["INSERT"]})
    decision = check_write(p, sqlparser.parse("INSERT INTO t SELECT * FROM s"))
    assert isinstance(decision, Deny)


def test_join_write_rejected():
    p = make_profile(write_allowed={"a": ["UPDATE"], "b": ["UPDATE"]})
    decision = check_write(
        p, sqlparser.parse("UPDATE a JOIN b ON a.id=b.id SET a.x=1 WHERE a.id=1")
    )
    assert isinstance(decision, Deny)


def test_unknown_statement_rejected():
    p = make_profile()
    # 'EXPLAIN' isn't in our read/write taxonomy; it must go via db_explain.
    decision = check_read(p, sqlparser.parse("EXPLAIN SELECT 1"))
    assert isinstance(decision, Deny)
