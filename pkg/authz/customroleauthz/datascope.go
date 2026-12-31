package customroleauthz

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/clickhousesql"
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/http/render"
	"github.com/SigNoz/signoz/pkg/querybuilder"
	"github.com/SigNoz/signoz/pkg/telemetrystore"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/types/coretypes"
	qbtypes "github.com/SigNoz/signoz/pkg/types/querybuildertypes/querybuildertypesv5"
	"github.com/SigNoz/signoz/pkg/types/spantypes"
	"github.com/SigNoz/signoz/pkg/types/telemetrytypes"
	"github.com/SigNoz/signoz/pkg/valuer"
	"github.com/gorilla/mux"
	"github.com/huandu/go-sqlbuilder"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
)

const substituteVarsRoute = "/api/v5/substitute_vars"

var queryRoutes = []string{
	"/api/v5/query_range",
	"/api/v5/query_range/preview",
	"/api/v1/export_raw_data",
	substituteVarsRoute,
}

type grant struct {
	key   string
	value string
}

func (grant grant) expression() string {
	return grant.key + " = " + querybuilder.FilterStringLiteral(grant.value)
}

// DataScope narrows the logs and traces requests of a user to the key/value grants of their
// custom roles. A request it cannot narrow is left to the regular authorization check.
type DataScope struct {
	logger         *slog.Logger
	authz          authz.AuthZ
	telemetryStore telemetrystore.TelemetryStore
}

func NewDataScope(logger *slog.Logger, authz authz.AuthZ, telemetryStore telemetrystore.TelemetryStore) *DataScope {
	return &DataScope{logger: logger, authz: authz, telemetryStore: telemetryStore}
}

// Wrap must run after the identity and resource middlewares: it reads the claims and replaces the
// resolved resources.
func (scope *DataScope) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		route := mux.CurrentRoute(req)
		if route == nil {
			next.ServeHTTP(rw, req)
			return
		}

		template, _ := route.GetPathTemplate()
		isQuery := slices.Contains(queryRoutes, template)
		isTrace := strings.Contains(template, "/traces/{traceID}/")
		claims, err := authtypes.ClaimsFromContext(req.Context())
		if (!isQuery && !isTrace) || err != nil {
			next.ServeHTTP(rw, req)
			return
		}

		if isQuery {
			req, err = scope.scopeQueries(req, claims, template != substituteVarsRoute)
		} else {
			req, err = scope.scopeTrace(req, claims)
		}
		if err != nil {
			scope.logger.WarnContext(req.Context(), "failed to scope telemetry request", errors.Attr(err))
			render.Error(rw, err)
			return
		}

		next.ServeHTTP(rw, req)
	})
}

func (scope *DataScope) scopeQueries(req *http.Request, claims authtypes.Claims, rewrite bool) (*http.Request, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return req, errors.WrapInvalidInputf(err, errors.CodeInvalidInput, "cannot read request body")
	}
	req.Body = io.NopCloser(bytes.NewReader(body))

	payload := make(map[string]any)
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		return req, nil
	}

	if _, err := field[any](payload, "variables"); err != nil {
		return req, err
	}
	request := struct {
		Variables map[string]qbtypes.VariableItem `json:"variables"`
	}{}
	if err := json.Unmarshal(body, &request); err != nil {
		return req, nil
	}

	composite, err := field[map[string]any](payload, "compositeQuery")
	if err != nil {
		return req, err
	}
	queries, err := field[[]any](composite, "queries")
	if err != nil {
		return req, err
	}

	grantsByTarget := make(map[string][]grant)
	resources := make([]coretypes.ResourceWithID, 0)
	unscoped := make([]any, 0)

	for _, raw := range queries {
		query, _ := raw.(map[string]any)
		queryType, resource, spec, err := scopableQuery(query)
		if err != nil {
			return req, err
		}
		if resource == nil {
			unscoped = append(unscoped, raw)
			continue
		}

		target := queryType + ":" + resource.Kind().String()
		grants, ok := grantsByTarget[target]
		if !ok {
			grants, err = scope.grants(req.Context(), claims, queryType, resource)
			if err != nil {
				return req, err
			}
			grantsByTarget[target] = grants
		}
		if len(grants) == 0 {
			unscoped = append(unscoped, raw)
			continue
		}

		if err := scopeFilter(spec, grants, request.Variables); err != nil {
			return req, err
		}
		resources = append(resources, grantResources(queryType, resource, grants)...)
	}

	if len(resources) == 0 {
		return req, nil
	}

	scopedBody, err := json.Marshal(payload)
	if err != nil {
		return req, errors.WrapInternalf(err, errors.CodeInternal, "cannot encode scoped request")
	}

	if len(unscoped) > 0 {
		composite["queries"] = unscoped
		unscopedBody, err := json.Marshal(payload)
		if err != nil {
			return req, errors.WrapInternalf(err, errors.CodeInternal, "cannot encode scoped request")
		}

		unscopedResources, err := querybuilder.QueryRangeResources(coretypes.ExtractorContext{Request: req, RequestBody: unscopedBody})
		if err != nil {
			return req, err
		}
		resources = append(resources, unscopedResources...)
	}

	if rewrite {
		req.Body = io.NopCloser(bytes.NewReader(scopedBody))
		req.ContentLength = int64(len(scopedBody))
	}

	return withResources(req, resources), nil
}

// scopeTrace opens a trace only when every one of its spans matches a grant, so a trace that crosses
// into another team's services stays closed.
func (scope *DataScope) scopeTrace(req *http.Request, claims authtypes.Claims) (*http.Request, error) {
	queryType := qbtypes.QueryTypeBuilder.StringValue()
	resource := coretypes.ResourceTelemetryResourceTraces

	grants, err := scope.grants(req.Context(), claims, queryType, resource)
	if err != nil || len(grants) == 0 {
		return req, err
	}

	covered, err := scope.coversTrace(req.Context(), mux.Vars(req)["traceID"], grants)
	if err != nil || !covered {
		return req, err
	}

	return withResources(req, grantResources(queryType, resource, grants)), nil
}

func (scope *DataScope) coversTrace(ctx context.Context, traceID string, grants []grant) (bool, error) {
	bounds := sqlbuilder.NewSelectBuilder()
	bounds.Select("toInt64(toUnixTimestamp(min(start)))", "toInt64(toUnixTimestamp(max(end)))", "count()")
	bounds.From(spantypes.TraceDB + "." + spantypes.TraceSummaryTable)
	bounds.Where(bounds.E("trace_id", traceID))
	query, args := bounds.BuildWithFlavor(sqlbuilder.ClickHouse)

	var start, end int64
	var summaries uint64
	if err := scope.telemetryStore.ClickhouseDB().QueryRow(ctx, query, args...).Scan(&start, &end, &summaries); err != nil {
		return false, errors.WrapInternalf(err, errors.CodeInternal, "cannot read trace bounds")
	}
	if summaries == 0 {
		return false, nil
	}

	spans := sqlbuilder.NewSelectBuilder()
	matches := make([]string, 0, len(grants))
	for _, grant := range grants {
		name := strings.TrimPrefix(grant.key, "resource.")
		column := sqlbuilder.Escape("resource." + clickhousesql.Identifier(name) + "::String")
		value := "if(notEmpty(" + column + "), " + column + ", resources_string['" + name + "'])"
		matches = append(matches, spans.E(value, grant.value))
	}
	spans.Select("count()", "countIf(NOT ("+strings.Join(matches, " OR ")+"))")
	spans.From(spantypes.TraceDB + "." + spantypes.TraceTable)
	spans.Where(
		spans.E("trace_id", traceID),
		spans.GE("ts_bucket_start", start-1800),
		spans.LE("ts_bucket_start", end),
	)
	query, args = spans.BuildWithFlavor(sqlbuilder.ClickHouse)

	var total, hidden uint64
	if err := scope.telemetryStore.ClickhouseDB().QueryRow(ctx, query, args...).Scan(&total, &hidden); err != nil {
		return false, errors.WrapInternalf(err, errors.CodeInternal, "cannot check the spans of the trace")
	}

	return total > 0 && hidden == 0, nil
}

// grants returns the key/value grants of the caller, or none when the caller reads everything or
// holds a grant that cannot be written as a filter.
func (scope *DataScope) grants(ctx context.Context, claims authtypes.Claims, queryType string, resource coretypes.Resource) ([]grant, error) {
	orgID, err := valuer.NewUUID(claims.OrgID)
	if err != nil {
		return nil, err
	}

	everything, err := querybuilder.TelemetrySelector(ctx, resource, queryType+"/"+coretypes.WildCardSelectorString, orgID)
	if err != nil {
		return nil, err
	}

	err = scope.authz.CheckWithTupleCreation(ctx, claims, orgID, authtypes.Relation{Verb: coretypes.VerbRead}, resource, everything, nil)
	if err == nil {
		return nil, nil
	}
	if !errors.Asc(err, authtypes.ErrCodeAuthZForbidden) {
		return nil, err
	}

	subject, err := newSubject(claims, orgID)
	if err != nil {
		return nil, err
	}

	assignments, err := scope.authz.ReadTuples(ctx, &openfgav1.ReadRequestTupleKey{
		User:     subject,
		Relation: coretypes.VerbAssignee.StringValue(),
		Object:   coretypes.TypeRole.StringValue() + ":",
	})
	if err != nil {
		return nil, err
	}

	prefix := coretypes.NewResourceRole().Object(orgID, "")
	names := make([]string, 0, len(assignments))
	for _, assignment := range assignments {
		if name, ok := strings.CutPrefix(assignment.GetObject(), prefix); ok {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}

	roles, err := scope.authz.ListByOrgIDAndNames(ctx, orgID, names)
	if err != nil {
		return nil, err
	}

	grants := make([]grant, 0)
	for _, role := range roles {
		for _, group := range role.TransactionGroups {
			if group.Relation.Verb != coretypes.VerbRead || group.ObjectGroup.Resource.Kind != resource.Kind() || !group.ObjectGroup.Resource.Type.Equals(resource.Type()) {
				continue
			}

			for _, selector := range group.ObjectGroup.Selectors {
				parts := strings.SplitN(selector.String(), "/", 3)
				if parts[0] != queryType || len(parts) != 3 {
					continue
				}

				key, ok := telemetrytypes.NewTelemetryGrantKey(parts[1])
				if !ok || parts[2] == coretypes.WildCardSelectorString {
					return nil, nil
				}

				candidate := grant{key: key, value: parts[2]}
				if !slices.Contains(grants, candidate) {
					grants = append(grants, candidate)
				}
			}
		}
	}

	return grants, nil
}

func scopableQuery(query map[string]any) (string, coretypes.Resource, map[string]any, error) {
	queryType, err := field[string](query, "type")
	if err != nil {
		return "", nil, nil, err
	}

	switch queryType {
	case qbtypes.QueryTypeBuilder.StringValue(), qbtypes.QueryTypeSubQuery.StringValue(), qbtypes.QueryTypeBuilderAI.StringValue():
	default:
		return queryType, nil, nil, nil
	}

	spec, err := field[map[string]any](query, "spec")
	if err != nil {
		return "", nil, nil, err
	}
	signal, err := field[string](spec, "signal")
	if err != nil {
		return "", nil, nil, err
	}
	source, err := field[string](spec, "source")
	if err != nil {
		return "", nil, nil, err
	}

	switch {
	case queryType == qbtypes.QueryTypeBuilderAI.StringValue():
		return queryType, coretypes.ResourceTelemetryResourceTraces, spec, nil
	case source != "":
		return queryType, nil, nil, nil
	case signal == telemetrytypes.SignalTraces.StringValue():
		return queryType, coretypes.ResourceTelemetryResourceTraces, spec, nil
	case signal == telemetrytypes.SignalLogs.StringValue():
		return queryType, coretypes.ResourceTelemetryResourceLogs, spec, nil
	default:
		return queryType, nil, nil, nil
	}
}

func scopeFilter(spec map[string]any, grants []grant, variables map[string]qbtypes.VariableItem) error {
	filter, err := field[map[string]any](spec, "filter")
	if err != nil {
		return err
	}
	expression, err := field[string](filter, "expression")
	if err != nil {
		return err
	}

	expressions := make([]string, 0, len(grants))
	for _, grant := range grants {
		// The query builder replaces any value that names a variable, with or without its leading "$".
		for name := range variables {
			if name == grant.value || name == grant.value[1:] {
				return errors.NewInvalidInputf(errors.CodeInvalidInput, "variable %q conflicts with a value your role filters on, rename it", name)
			}
		}
		expressions = append(expressions, grant.expression())
	}
	scoped := "(" + strings.Join(expressions, " OR ") + ")"

	if strings.TrimSpace(expression) != "" {
		// Parsed on its own first: "a) OR (b" would otherwise close the parentheses added here.
		if _, err := querybuilder.NormalizeWhereClause(expression, variables); err != nil {
			return err
		}
		scoped += " AND (" + expression + ")"
	}

	spec["filter"] = map[string]any{"expression": scoped}

	return nil
}

func grantResources(queryType string, resource coretypes.Resource, grants []grant) []coretypes.ResourceWithID {
	resources := make([]coretypes.ResourceWithID, 0, len(grants))
	for _, grant := range grants {
		resources = append(resources, coretypes.ResourceWithID{Resource: resource, ID: queryType + "/" + grant.expression()})
	}

	return resources
}

func withResources(req *http.Request, resources []coretypes.ResourceWithID) *http.Request {
	resolved := make([]coretypes.ResolvedResource, 0, len(resources))
	for _, resource := range resources {
		resolved = append(resolved, coretypes.NewResolvedResourceWithID(coretypes.VerbRead, coretypes.ActionCategoryDataAccess, resource.Resource, resource.ID, querybuilder.TelemetrySelector))
	}

	return req.WithContext(coretypes.NewContextWithResolvedResources(req.Context(), resolved))
}

// field rejects a key that differs only by case, because encoding/json would accept it later in place
// of the one checked here.
func field[T any](object map[string]any, name string) (T, error) {
	var zero T
	for key := range object {
		if key != name && strings.EqualFold(key, name) {
			return zero, errors.NewInvalidInputf(errors.CodeInvalidInput, "unknown field %q", key)
		}
	}

	value, ok := object[name]
	if !ok || value == nil {
		return zero, nil
	}

	typed, ok := value.(T)
	if !ok {
		return zero, errors.NewInvalidInputf(errors.CodeInvalidInput, "invalid value for field %q", name)
	}

	return typed, nil
}
