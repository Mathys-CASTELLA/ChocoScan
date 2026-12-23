"""Sonde GraphQL : introspection, batching, devinette du chemin, quête."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from chocoscan import graphql, quests
from chocoscan.parsers.bounty import parse_graphql
from chocoscan.webtools import opener
from chocoscan.workspace import Finding, State, merge_results

SCHEMA = {
    "__schema": {
        "queryType": {"name": "Query", "fields": [{"name": "users", "args": [{"name": "id"}]}]},
        "mutationType": {"name": "Mutation", "fields": [{"name": "changePassword",
                                                         "args": [{"name": "token"}, {"name": "newPassword"}]}]},
    }
}


class GraphQL(BaseHTTPRequestHandler):
    """Faux serveur GraphQL : introspection activée, batching accepté, seulement sur /graphql."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.path != "/graphql":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers["Content-Length"])
        body = json.loads(self.rfile.read(length))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        if isinstance(body, list):                                  # requête en lot (batching)
            self.wfile.write(json.dumps([{"data": {"__typename": "Query"}} for _ in body]).encode())
        elif "__schema" in body.get("query", ""):
            self.wfile.write(json.dumps({"data": SCHEMA}).encode())
        else:
            self.wfile.write(json.dumps({"data": {"__typename": "Query"}}).encode())


class NoIntrospection(BaseHTTPRequestHandler):
    """Un serveur GraphQL qui répond, mais refuse l'introspection et le batching."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if isinstance(body, list):
            self.wfile.write(json.dumps({"errors": [{"message": "batching disabled"}]}).encode())
        elif "__schema" in body.get("query", ""):
            self.wfile.write(json.dumps({"errors": [{"message": "introspection disabled"}]}).encode())
        else:
            self.wfile.write(json.dumps({"data": {"__typename": "Query"}}).encode())


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture
def base():
    srv = _serve(GraphQL)
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture
def locked():
    srv = _serve(NoIntrospection)
    yield f"http://127.0.0.1:{srv.server_port}/graphql"
    srv.shutdown()


def _state():
    return State(name="x", target="127.0.0.1", scope=["127.0.0.1"])


def test_looks_like_graphql_accepts_data_or_errors_only():
    assert graphql.looks_like_graphql({"data": {}})
    assert graphql.looks_like_graphql({"errors": []})
    assert not graphql.looks_like_graphql({"status": "ok"})
    assert not graphql.looks_like_graphql("not even a dict")


def test_find_endpoint_uses_the_given_url_directly_when_it_already_answers(base):
    op = opener(state=_state())
    assert graphql.find_endpoint(op, base + "/graphql", False, 0.0) == base + "/graphql"


def test_find_endpoint_without_guess_gives_up_on_a_wrong_url(base):
    op = opener(state=_state())
    assert graphql.find_endpoint(op, base + "/nope", False, 0.0) is None


def test_find_endpoint_with_guess_tries_the_usual_paths(base):
    op = opener(state=_state())
    assert graphql.find_endpoint(op, base, True, 0.0) == base + "/graphql"


def test_introspection_lists_queries_and_mutations_with_their_arguments(base):
    op = opener(state=_state())
    ops = graphql.introspect(op, base + "/graphql")
    assert "query.users(id)" in ops
    assert "mutation.changePassword(token, newPassword)" in ops


def test_introspection_is_none_when_the_server_refuses_it(locked):
    op = opener(state=_state())
    assert graphql.introspect(op, locked) is None


def test_batching_true_when_a_list_of_two_queries_gets_two_answers(base):
    op = opener(state=_state())
    assert graphql.batches(op, base + "/graphql") is True


def test_batching_false_when_the_server_rejects_a_list(locked):
    op = opener(state=_state())
    assert graphql.batches(op, locked) is False


def _write_jsonl(tmp_path, *lines):
    base = tmp_path / "graphql"
    base.with_suffix(".json").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return base


def test_parser_reports_introspection_and_batching_as_separate_findings(tmp_path):
    base = _write_jsonl(tmp_path, json.dumps({
        "url": "http://127.0.0.1/graphql", "introspection": True,
        "operations": ["query.users(id)", "mutation.changePassword(token, newPassword)"], "batching": True}))
    res = parse_graphql(base, "", State(name="x", target="127.0.0.1", scope=["127.0.0.1"]))
    titles = {f.title for f in res.findings}
    assert any("2 opération" in t for t in titles)
    assert "Batching GraphQL accepté" in titles


def test_parser_ignores_a_locked_down_endpoint_out_of_scope(tmp_path):
    base = _write_jsonl(tmp_path, json.dumps({
        "url": "http://ailleurs.com/graphql", "introspection": True, "operations": ["query.x()"], "batching": False}))
    res = parse_graphql(base, "", State(name="x", target="127.0.0.1", scope=["127.0.0.1"]))
    assert res.findings == []


def test_introspection_finding_becomes_a_quest_with_the_operations_in_the_hint():
    st = _state()
    merge_results(st, findings=[Finding(source="graphql", severity="medium",
                                        title="Introspection GraphQL activée : 1 opération(s)",
                                        url="http://127.0.0.1/graphql", detail="mutation.changePassword(token)")])
    q = next(q for q in quests.build(st)["quests"] if q["id"].startswith("enum:graphql:"))
    assert "changePassword" in q["why"]
    assert q["request"]["method"] == "POST" and q["request"]["url"] == "http://127.0.0.1/graphql"


def test_batching_finding_becomes_a_quest_proposing_a_login_bruteforce_batch():
    st = _state()
    merge_results(st, findings=[Finding(source="graphql", severity="low", title="Batching GraphQL accepté",
                                        url="http://127.0.0.1/graphql", detail="")])
    q = next(q for q in quests.build(st)["quests"] if q["id"].startswith("enum:graphql-batch:"))
    assert "login" in q["request"]["body"]


def test_registry_has_no_binary_dependency():
    from chocoscan.registry import load_registry
    tool = load_registry().get("graphql-probe")
    assert tool.parser == "graphql" and tool.needs == ""
