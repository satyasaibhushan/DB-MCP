import pytest

from db_mcp import sqlparser


def test_parse_select():
    p = sqlparser.parse("SELECT COUNT(*) FROM tool_failures")
    assert p.statement_type == "SELECT"
    assert p.tables == ("tool_failures",)
    assert not p.has_where


def test_parse_update_with_where():
    p = sqlparser.parse("UPDATE tool_failures SET status = 'resolved' WHERE id = 1")
    assert p.statement_type == "UPDATE"
    assert p.tables == ("tool_failures",)
    assert p.has_where


def test_parse_update_without_where():
    p = sqlparser.parse("UPDATE tool_failures SET status = 'resolved'")
    assert p.statement_type == "UPDATE"
    assert not p.has_where


def test_parse_delete():
    p = sqlparser.parse("DELETE FROM agent_threads WHERE id = 1")
    assert p.statement_type == "DELETE"
    assert p.tables == ("agent_threads",)


def test_parse_drop():
    p = sqlparser.parse("DROP TABLE tool_failures")
    assert p.statement_type == "DROP"


def test_parse_rejects_multistatement():
    with pytest.raises(sqlparser.SQLParseError):
        sqlparser.parse("SELECT 1; SELECT 2")


def test_parse_qualified_table():
    p = sqlparser.parse("SELECT * FROM mydb.tool_failures")
    assert p.tables == ("mydb.tool_failures",)


def test_parse_excludes_cte_names():
    p = sqlparser.parse(
        "WITH recent AS (SELECT * FROM tool_failures) SELECT * FROM recent"
    )
    assert "recent" not in p.tables
    assert "tool_failures" in p.tables


def test_parse_join_detection():
    p = sqlparser.parse("SELECT * FROM a JOIN b ON a.id = b.id")
    assert p.has_join
    assert set(p.tables) == {"a", "b"}


def test_parse_insert_select_detection():
    p = sqlparser.parse("INSERT INTO t SELECT * FROM s")
    assert p.is_insert_select


def test_parse_rejects_empty():
    with pytest.raises(sqlparser.SQLParseError):
        sqlparser.parse("   ")


def test_normalize_stable_across_whitespace_and_comments():
    a = sqlparser.normalize("SELECT  1 -- hi\nFROM dual")
    b = sqlparser.normalize("SELECT 1 FROM dual")
    assert a == b


def test_normalize_strips_trailing_semicolon():
    a = sqlparser.normalize("SELECT 1;")
    b = sqlparser.normalize("SELECT 1")
    assert a == b


def test_driver_sql_converts_placeholders():
    converted, count = sqlparser.driver_sql(
        "SELECT id FROM thread_messages WHERE content LIKE ? AND role = ?"
    )
    assert count == 2
    assert converted == "SELECT id FROM thread_messages WHERE content LIKE %s AND role = %s"


def test_driver_sql_ignores_question_mark_in_string_literal():
    converted, count = sqlparser.driver_sql("SELECT * FROM t WHERE a = 'what?' AND b = ?")
    assert count == 1
    assert converted == "SELECT * FROM t WHERE a = 'what?' AND b = %s"


def test_driver_sql_doubles_percent_literals():
    converted, count = sqlparser.driver_sql(
        "SELECT DATE_FORMAT(created_at, '%Y') FROM t WHERE content LIKE ?"
    )
    assert count == 1
    assert "'%%Y'" in converted
    assert converted.endswith("LIKE %s")


def test_driver_sql_no_placeholders():
    converted, count = sqlparser.driver_sql("SELECT 1")
    assert count == 0
    assert converted == "SELECT 1"


def test_parse_accepts_question_mark_placeholder():
    p = sqlparser.parse("SELECT id FROM thread_messages WHERE content LIKE ?")
    assert p.statement_type == "SELECT"
    assert p.tables == ("thread_messages",)
    assert p.has_where
