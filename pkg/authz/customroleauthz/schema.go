package customroleauthz

import (
	"strings"

	"github.com/SigNoz/signoz/pkg/types/coretypes"
	openfgapkgtransformer "github.com/openfga/language/pkg/go/transformer"
)

// newSchema derives the model from coretypes so that types and verbs added upstream need no change here.
func newSchema() []openfgapkgtransformer.ModuleFile {
	var dsl strings.Builder
	dsl.WriteString("module base\n")

	for _, resourceType := range coretypes.Types {
		dsl.WriteString("\ntype " + resourceType.StringValue() + "\n")

		if len(resourceType.AllowedVerbs()) == 0 {
			continue
		}

		dsl.WriteString("  relations\n")
		for _, verb := range resourceType.AllowedVerbs() {
			subjects := "[role#assignee]"
			if verb == coretypes.VerbAssignee {
				subjects = "[user, serviceaccount, anonymous]"
			}

			dsl.WriteString("    define " + verb.StringValue() + ": " + subjects + "\n")
		}
	}

	return []openfgapkgtransformer.ModuleFile{{Name: "base.fga", Contents: dsl.String()}}
}
