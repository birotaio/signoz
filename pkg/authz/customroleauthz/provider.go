package customroleauthz

import (
	"context"
	"strconv"

	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/authz/authzstore/sqlauthzstore"
	"github.com/SigNoz/signoz/pkg/authz/openfgaauthz"
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/factory"
	"github.com/SigNoz/signoz/pkg/sqlstore"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/types/coretypes"
	"github.com/SigNoz/signoz/pkg/valuer"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
)

// OpenFGA rejects a BatchCheck above its default maxChecksPerBatchCheck.
const maxChecksPerBatch = 50

type provider struct {
	authz.AuthZ
	store              authtypes.RoleStore
	registry           *authtypes.Registry
	onBeforeRoleDelete []authz.OnBeforeRoleDelete
}

func NewProviderFactory(sqlstore sqlstore.SQLStore, openfgaDataStore storage.OpenFGADatastore, onBeforeRoleDelete []authz.OnBeforeRoleDelete, registry *authtypes.Registry) factory.ProviderFactory[authz.AuthZ, authz.Config] {
	base := openfgaauthz.NewProviderFactory(sqlstore, newSchema(), openfgaDataStore, registry)

	return factory.NewProviderFactory(base.Name(), func(ctx context.Context, settings factory.ProviderSettings, config authz.Config) (authz.AuthZ, error) {
		baseAuthZ, err := base.New(ctx, settings, config)
		if err != nil {
			return nil, err
		}

		return &provider{
			AuthZ:              baseAuthZ,
			store:              sqlauthzstore.NewSqlAuthzStore(sqlstore),
			registry:           registry,
			onBeforeRoleDelete: onBeforeRoleDelete,
		}, nil
	})
}

func (provider *provider) BatchCheck(ctx context.Context, tuples map[string]*openfgav1.TupleKey) (map[string]*authtypes.TupleKeyAuthorization, error) {
	results := make(map[string]*authtypes.TupleKeyAuthorization, len(tuples))
	batch := make(map[string]*openfgav1.TupleKey, maxChecksPerBatch)

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}

		response, err := provider.AuthZ.BatchCheck(ctx, batch)
		if err != nil {
			return err
		}

		for id, result := range response {
			results[id] = result
		}
		clear(batch)

		return nil
	}

	for id, tuple := range tuples {
		batch[id] = tuple
		if len(batch) == maxChecksPerBatch {
			if err := flush(); err != nil {
				return nil, err
			}
		}
	}

	if err := flush(); err != nil {
		return nil, err
	}

	return results, nil
}

func (provider *provider) CheckWithTupleCreation(ctx context.Context, claims authtypes.Claims, orgID valuer.UUID, relation authtypes.Relation, resource coretypes.Resource, selectors []coretypes.Selector, _ []coretypes.Selector) error {
	subject, err := newSubject(claims, orgID)
	if err != nil {
		return err
	}

	return provider.checkAny(ctx, subject, orgID, relation, resource, selectors)
}

func (provider *provider) CheckWithTupleCreationWithoutClaims(ctx context.Context, orgID valuer.UUID, relation authtypes.Relation, resource coretypes.Resource, selectors []coretypes.Selector, _ []coretypes.Selector) error {
	subject, err := authtypes.NewSubject(coretypes.NewResourceAnonymous(), coretypes.AnonymousUser.String(), orgID, nil)
	if err != nil {
		return err
	}

	return provider.checkAny(ctx, subject, orgID, relation, resource, selectors)
}

func (provider *provider) CheckTransactions(ctx context.Context, subject string, orgID valuer.UUID, transactions []*authtypes.Transaction) ([]*authtypes.TransactionWithAuthorization, error) {
	tuples, correlations, err := authtypes.NewTuplesFromTransactionsWithCorrelations(transactions, subject, orgID)
	if err != nil {
		return nil, err
	}

	results, err := provider.BatchCheck(ctx, tuples)
	if err != nil {
		return nil, err
	}

	output := make([]*authtypes.TransactionWithAuthorization, len(transactions))
	for index, transaction := range transactions {
		id := transaction.ID.StringValue()

		authorized := results[id].Authorized
		for _, correlationID := range correlations[id] {
			authorized = authorized || results[correlationID].Authorized
		}

		output[index] = &authtypes.TransactionWithAuthorization{Transaction: transaction, Authorized: authorized}
	}

	return output, nil
}

func (provider *provider) Create(ctx context.Context, orgID valuer.UUID, role *authtypes.Role) error {
	tuples, err := authtypes.NewTuplesFromTransactionGroups(role.Name, orgID, role.TransactionGroups)
	if err != nil {
		return err
	}

	// The row goes first: its unique name keeps a duplicate create from widening the existing role.
	if err := provider.store.Create(ctx, role); err != nil {
		return err
	}

	if err := provider.Write(ctx, tuples, nil); err != nil {
		return errors.Join(err, provider.store.Delete(ctx, orgID, role.ID))
	}

	return nil
}

func (provider *provider) Update(ctx context.Context, orgID valuer.UUID, role *authtypes.Role) error {
	if err := role.ErrIfManaged(); err != nil {
		return err
	}

	desired, err := authtypes.NewTuplesFromTransactionGroups(role.Name, orgID, role.TransactionGroups)
	if err != nil {
		return err
	}

	existing, err := provider.readRoleTuples(ctx, orgID, role.Name)
	if err != nil {
		return err
	}

	additions, deletions := authtypes.DiffTuples(existing, desired)
	if err := provider.Write(ctx, additions, deletions); err != nil {
		return err
	}

	return provider.store.Update(ctx, orgID, role)
}

func (provider *provider) Delete(ctx context.Context, orgID valuer.UUID, id valuer.UUID) error {
	role, err := provider.store.Get(ctx, orgID, id)
	if err != nil {
		return err
	}

	if err := role.ErrIfManaged(); err != nil {
		return err
	}

	for _, callback := range provider.onBeforeRoleDelete {
		if err := callback(ctx, orgID, id, role.Name); err != nil {
			return err
		}
	}

	tuples, err := provider.readRoleTuples(ctx, orgID, role.Name)
	if err != nil {
		return err
	}

	if err := provider.Write(ctx, nil, tuples); err != nil {
		return err
	}

	return provider.store.Delete(ctx, orgID, id)
}

func (provider *provider) CreateManagedUserRoleTransactions(ctx context.Context, orgID valuer.UUID, userID valuer.UUID) error {
	tuples := make([]*openfgav1.TupleKey, 0)
	for name, transactions := range provider.registry.ManagedRoleTransactions() {
		subject := authtypes.MustNewSubject(coretypes.NewResourceRole(), name, orgID, &coretypes.VerbAssignee)

		roleTuples, err := authtypes.NewTuplesFromTransactions(transactions, subject, orgID)
		if err != nil {
			return err
		}

		for _, tuple := range roleTuples {
			tuples = append(tuples, tuple)
		}
	}

	if err := provider.Write(ctx, tuples, nil); err != nil {
		return err
	}

	anonymous := authtypes.MustNewSubject(coretypes.NewResourceAnonymous(), coretypes.AnonymousUser.String(), orgID, nil)
	if err := provider.Grant(ctx, orgID, []string{authtypes.SigNozAnonymousRoleName}, anonymous); err != nil {
		return err
	}

	return provider.AuthZ.CreateManagedUserRoleTransactions(ctx, orgID, userID)
}

func (provider *provider) checkAny(ctx context.Context, subject string, orgID valuer.UUID, relation authtypes.Relation, resource coretypes.Resource, selectors []coretypes.Selector) error {
	tuples := make(map[string]*openfgav1.TupleKey, len(selectors))
	for index, tuple := range authtypes.NewTuples(resource, subject, relation, selectors, orgID) {
		tuples[strconv.Itoa(index)] = tuple
	}

	results, err := provider.BatchCheck(ctx, tuples)
	if err != nil {
		return err
	}

	for _, result := range results {
		if result.Authorized {
			return nil
		}
	}

	return errors.Newf(errors.TypeForbidden, authtypes.ErrCodeAuthZForbidden, "subjects are not authorized for requested access")
}

func (provider *provider) readRoleTuples(ctx context.Context, orgID valuer.UUID, name string) ([]*openfgav1.TupleKey, error) {
	subject := authtypes.MustNewSubject(coretypes.NewResourceRole(), name, orgID, &coretypes.VerbAssignee)

	tuples := make([]*openfgav1.TupleKey, 0)
	for _, resourceType := range provider.registry.Types() {
		typeTuples, err := provider.ReadTuples(ctx, &openfgav1.ReadRequestTupleKey{User: subject, Object: resourceType.StringValue() + ":"})
		if err != nil {
			return nil, err
		}

		tuples = append(tuples, typeTuples...)
	}

	return tuples, nil
}

func newSubject(claims authtypes.Claims, orgID valuer.UUID) (string, error) {
	if claims.Principal == authtypes.PrincipalServiceAccount {
		return authtypes.NewSubject(coretypes.NewResourceServiceAccount(), claims.ServiceAccountID, orgID, nil)
	}

	return authtypes.NewSubject(coretypes.NewResourceUser(), claims.UserID, orgID, nil)
}
