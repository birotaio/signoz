import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from http import HTTPStatus

import pytest
import requests

from fixtures import types
from fixtures.auth import USER_ADMIN_EMAIL, USER_ADMIN_PASSWORD, change_user_role, create_active_user
from fixtures.logs import Logs
from fixtures.querier import make_query_request
from fixtures.role import transaction_group
from fixtures.traces import TraceIdGenerator, Traces

user_password = "password123Z$"
role = "data-scope-embedded"
email = "data-scope-embedded@telemetry.test"
selectors = ["builder_query/resource.team/embedded", "builder_query/resource.service.name/bike-router"]

own, router, foreign, mixed = (TraceIdGenerator.trace_id() for _ in range(4))
spans = {trace: TraceIdGenerator.span_id() for trace in (own, router, foreign, mixed)}
visible = {"bench", "route"}


def raw_query(signal: str, expression: str | None = None, **spec: object) -> dict:
    query = {"name": "A", "signal": signal, "limit": 100, **spec}
    if signal == "traces":
        query["selectFields"] = [{"name": "name", "fieldContext": "span"}]
    if expression is not None:
        query["filter"] = {"expression": expression}
    return {"type": "builder_query", "spec": query}


def names(response: requests.Response, signal: str) -> set[str]:
    assert response.status_code == HTTPStatus.OK, response.text
    rows = response.json()["data"]["data"]["results"][0]["rows"] or []
    return {row["data"]["name" if signal == "traces" else "body"] for row in rows}


@pytest.fixture(name="window", scope="module")
def window_fixture() -> tuple[int, int]:
    now = datetime.now(tz=UTC)
    return int((now - timedelta(minutes=10)).timestamp() * 1000), int((now + timedelta(minutes=10)).timestamp() * 1000)


@pytest.fixture(name="seed")
def seed_fixture(insert_logs: Callable[[list[Logs]], None], insert_traces: Callable[[list[Traces]], None]) -> None:
    now = datetime.now(tz=UTC)
    at = now - timedelta(seconds=30)
    cacheable = now - timedelta(minutes=20)
    embedded = {"service.name": "ftf", "team": "embedded"}
    bike_router = {"service.name": "bike-router"}
    payment = {"service.name": "payment", "team": "backend"}
    insert_logs(
        [
            Logs(timestamp=at, resources=embedded, body="bench"),
            Logs(timestamp=at, resources=bike_router, body="route"),
            Logs(timestamp=at, resources=payment, body="pay"),
            Logs(timestamp=cacheable, resources=embedded, body="old-bench"),
            Logs(timestamp=cacheable, resources=payment, body="old-pay"),
        ]
    )
    insert_traces(
        [
            Traces(timestamp=at, trace_id=own, span_id=spans[own], name="bench", resources=embedded),
            Traces(timestamp=at, trace_id=router, span_id=spans[router], name="route", resources=bike_router, resource_write_mode="legacy_only"),
            Traces(timestamp=at, trace_id=foreign, span_id=spans[foreign], name="pay", resources=payment),
            Traces(timestamp=at, trace_id=mixed, span_id=spans[mixed], name="bench", resources=embedded),
            Traces(timestamp=at, trace_id=mixed, span_id=TraceIdGenerator.span_id(), parent_span_id=spans[mixed], name="pay", resources=payment),
            Traces(timestamp=cacheable, trace_id=TraceIdGenerator.trace_id(), span_id=TraceIdGenerator.span_id(), name="old-bench", resources=embedded),
            Traces(timestamp=cacheable, trace_id=TraceIdGenerator.trace_id(), span_id=TraceIdGenerator.span_id(), name="old-pay", resources=payment),
        ]
    )


def test_setup(
    signoz: types.SigNoz,
    create_user_admin: types.Operation,  # pylint: disable=unused-argument
    get_token: Callable[[str, str], str],
    create_role: Callable[..., str],
) -> None:
    admin_token = get_token(USER_ADMIN_EMAIL, USER_ADMIN_PASSWORD)
    create_role(admin_token, role, [transaction_group("read", "telemetryresource", kind, selectors) for kind in ("logs", "traces")])
    user_id = create_active_user(signoz, admin_token, email=email, role="signoz-viewer", password=user_password)
    change_user_role(signoz, admin_token, user_id, "signoz-viewer", role)


@pytest.mark.parametrize("signal", ["logs", "traces"])
@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        (None, visible),
        ("", visible),
        ("service.name = 'ftf'", {"bench"}),
        ("service.name = 'bike-router'", {"route"}),
        ("service.name = 'payment'", set()),
        ("resource.team = 'backend'", set()),
        ("service.name = 'ftf' OR service.name = 'payment'", {"bench"}),
        ("service.name != 'ftf'", {"route"}),
        ("NOT service.name = 'ftf'", {"route"}),
        ("service.name IN $service", {"bench"}),
    ],
)
def test_queries_return_only_granted_rows(
    signoz: types.SigNoz,
    get_token: Callable[[str, str], str],
    seed: None,  # pylint: disable=unused-argument
    window: tuple[int, int],
    signal: str,
    expression: str | None,
    expected: set[str],
) -> None:
    variables = {"service": {"type": "query", "value": ["ftf", "payment"]}} if expression and "$service" in expression else None
    response = make_query_request(signoz, get_token(email, user_password), *window, [raw_query(signal, expression)], request_type="raw", variables=variables)
    assert names(response, signal) == expected


@pytest.mark.parametrize("signal", ["logs", "traces"])
def test_cached_results_are_not_shared(
    signoz: types.SigNoz,
    get_token: Callable[[str, str], str],
    seed: None,  # pylint: disable=unused-argument
    signal: str,
) -> None:
    now = datetime.now(tz=UTC).replace(second=0, microsecond=0)
    start, end = int((now - timedelta(minutes=30)).timestamp() * 1000), int(now.timestamp() * 1000)
    query = {"type": "builder_query", "spec": {"name": "A", "signal": signal, "stepInterval": 60, "aggregations": [{"expression": "count()"}], "groupBy": [{"name": "service.name", "fieldContext": "resource"}]}}

    def services(user: str, password: str) -> set[str]:
        response = make_query_request(signoz, get_token(user, password), start, end, [json.loads(json.dumps(query))], no_cache=False)
        assert response.status_code == HTTPStatus.OK, response.text
        series = [entry for aggregation in response.json()["data"]["data"]["results"][0]["aggregations"] or [] for entry in aggregation["series"] or []]
        return {entry["labels"][0]["value"] for entry in series}

    for _ in range(2):
        assert services(USER_ADMIN_EMAIL, USER_ADMIN_PASSWORD) >= {"ftf", "payment"}
        assert services(email, user_password) <= {"ftf", "bike-router"}


@pytest.mark.parametrize("signal", ["logs", "traces"])
@pytest.mark.parametrize(
    ("expression", "variables"),
    [
        ("service.name = 'ftf') OR (service.name = 'payment'", None),
        ("service.name = 'ftf' OR", None),
        ("service.name = 'payment'", {"embedded": {"type": "query", "value": "backend"}}),
        ("service.name = 'payment'", {"mbedded": {"type": "query", "value": "backend"}}),
        ("service.name = 'payment'", {"embedded": {"type": "dynamic", "value": "__all__"}}),
    ],
)
def test_scope_cannot_be_escaped(
    signoz: types.SigNoz,
    get_token: Callable[[str, str], str],
    seed: None,  # pylint: disable=unused-argument
    window: tuple[int, int],
    signal: str,
    expression: str,
    variables: dict | None,
) -> None:
    response = make_query_request(signoz, get_token(email, user_password), *window, [raw_query(signal, expression)], request_type="raw", variables=variables)
    assert response.status_code == HTTPStatus.BAD_REQUEST, response.text


def test_keys_differing_by_case_are_rejected(
    signoz: types.SigNoz,
    get_token: Callable[[str, str], str],
    seed: None,  # pylint: disable=unused-argument
    window: tuple[int, int],
) -> None:
    allowed, denied = raw_query("logs"), raw_query("logs", "service.name = 'payment'")
    base = {"schemaVersion": "v1", "start": window[0], "end": window[1], "requestType": "raw", "compositeQuery": {"queries": [allowed]}}
    bodies = [
        base | {"CompositeQuery": {"queries": [denied]}},
        base | {"compositeQuery": {"queries": [allowed], "Queries": [denied]}},
        base | {"compositeQuery": {"queries": [allowed | {"Spec": denied["spec"]}]}},
        base | {"compositeQuery": {"queries": [{"type": "builder_query", "spec": allowed["spec"] | {"Filter": denied["spec"]["filter"]}}]}},
    ]
    for body in bodies:
        response = requests.post(signoz.self.host_configs["8080"].get("/api/v5/query_range"), json=body, headers={"Authorization": f"Bearer {get_token(email, user_password)}"}, timeout=10)
        assert response.status_code == HTTPStatus.BAD_REQUEST, response.text


@pytest.mark.parametrize(
    "query",
    [
        {"type": "clickhouse_sql", "spec": {"name": "B", "query": "SELECT body FROM signoz_logs.distributed_logs_v2"}},
        {"type": "promql", "spec": {"name": "B", "query": "up"}},
        {"type": "builder_query", "spec": {"name": "B", "signal": "logs", "source": "audit"}},
        {"type": "builder_query", "spec": {"name": "B", "signal": "metrics", "aggregations": [{"metricName": "up", "timeAggregation": "avg", "spaceAggregation": "avg"}]}},
    ],
    ids=["clickhouse_sql", "promql", "audit_logs", "metrics"],
)
@pytest.mark.parametrize("with_scoped_query", [False, True])
def test_other_queries_stay_denied(
    signoz: types.SigNoz,
    get_token: Callable[[str, str], str],
    window: tuple[int, int],
    query: dict,
    with_scoped_query: bool,
) -> None:
    queries = [raw_query("logs"), query] if with_scoped_query else [query]
    response = make_query_request(signoz, get_token(email, user_password), *window, queries, request_type="raw")
    assert response.status_code == HTTPStatus.FORBIDDEN, response.text


def trace_routes(trace_id: str) -> list[tuple[str, str, dict | None]]:
    span_id = spans[trace_id]
    return [
        ("GET", f"/api/v1/traces/{trace_id}/summary", None),
        ("POST", f"/api/v4/traces/{trace_id}/waterfall", {"selectedSpanId": "", "uncollapsedSpans": []}),
        ("POST", f"/api/v1/traces/{trace_id}/aggregations", {"aggregations": [{"field": {"name": "service.name", "fieldContext": "resource"}, "aggregation": "span_count"}]}),
        ("POST", f"/api/v3/traces/{trace_id}/flamegraph", {"selectedSpanId": ""}),
        ("GET", f"/api/v1/traces/{trace_id}/highlights", None),
        ("GET", f"/api/v1/traces/{trace_id}/spans", None),
        ("GET", f"/api/v1/traces/{trace_id}/spans/{span_id}", None),
    ]


@pytest.mark.parametrize(
    ("trace_id", "expected"),
    [(own, HTTPStatus.OK), (router, HTTPStatus.OK), (foreign, HTTPStatus.FORBIDDEN), (mixed, HTTPStatus.FORBIDDEN)],
    ids=["own", "granted_service", "foreign", "mixed"],
)
def test_trace_opens_only_when_every_span_is_granted(
    signoz: types.SigNoz,
    get_token: Callable[[str, str], str],
    seed: None,  # pylint: disable=unused-argument
    trace_id: str,
    expected: HTTPStatus,
) -> None:
    for method, path, body in trace_routes(trace_id):
        for user, password, status in [(email, user_password, expected), (USER_ADMIN_EMAIL, USER_ADMIN_PASSWORD, HTTPStatus.OK)]:
            response = requests.request(method, signoz.self.host_configs["8080"].get(path), json=body, headers={"Authorization": f"Bearer {get_token(user, password)}"}, timeout=10)
            assert response.status_code == status, f"{user} {path}: {response.text}"


def test_export_returns_only_granted_rows(
    signoz: types.SigNoz,
    get_token: Callable[[str, str], str],
    seed: None,  # pylint: disable=unused-argument
    window: tuple[int, int],
) -> None:
    body = {"schemaVersion": "v1", "start": window[0], "end": window[1], "requestType": "raw", "compositeQuery": {"queries": [raw_query("logs")]}}
    response = requests.post(signoz.self.host_configs["8080"].get("/api/v1/export_raw_data?format=jsonl"), json=body, headers={"Authorization": f"Bearer {get_token(email, user_password)}"}, timeout=10)
    assert response.status_code == HTTPStatus.OK, response.text
    assert "bench" in response.text
    assert "pay" not in response.text
