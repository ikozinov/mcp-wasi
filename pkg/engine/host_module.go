package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ikozinov/mcp-wasi/pkg/abi"
	"github.com/ikozinov/mcp-wasi/pkg/policy"
)

// HostModule allows registering native Go host tools alongside signed .mcpw
// bundles inside the unified Tool Scopes (REQ-006) and Onion Pipeline (REQ-007).
type HostModule interface {
	ID() string
	Describe() abi.DescribeResponse
	CallTool(ctx context.Context, req abi.CallToolRequest) (abi.CallToolResponse, error)
}

// HostModuleBinding pairs a HostModule with its prefix, tags, keywords, and tool scope policy.
type HostModuleBinding struct {
	Module     HostModule
	ToolPrefix *string
	Tags       []string
	Keywords   []string
	Tools      policy.ToolsPolicy
}

type managedHostModule struct {
	id             string
	toolPrefix     string
	tags           []string
	keywords       []string
	module         HostModule
	rawDesc        abi.DescribeResponse
	desc           abi.DescribeResponse
	scopes         map[string][]string
	effectiveTools policy.EffectiveToolsPolicy
}

func buildManagedHostModule(
	binding HostModuleBinding,
	mode Mode,
	defaultTools policy.EffectiveToolsPolicy,
) (*managedHostModule, error) {
	if binding.Module == nil {
		return nil, errors.New("host module binding has nil Module")
	}
	id := strings.TrimSpace(binding.Module.ID())
	if id == "" {
		return nil, errors.New("host module ID must not be empty")
	}
	desc := binding.Module.Describe()
	if err := validateHostModuleDescribe(id, desc); err != nil {
		return nil, err
	}
	effTools, err := policy.ResolveModuleToolsPolicy(id, binding.Tools, defaultTools)
	if err != nil {
		return nil, fmt.Errorf("host module %q tools policy: %w", id, err)
	}

	effDesc := abi.DescribeResponse{
		Name:              desc.Name,
		Version:           desc.Version,
		ResourceTemplates: slices.Clone(desc.ResourceTemplates),
	}
	scopes := make(map[string][]string, len(desc.Tools))
	for _, tool := range desc.Tools {
		dec := policy.EvaluateTool(tool, effTools)
		if dec.Allowed {
			effDesc.Tools = append(effDesc.Tools, tool)
			scopes[tool.Name] = dec.EffectiveScopes
		}
	}

	return &managedHostModule{
		id:             id,
		toolPrefix:     effectivePrefix(mode, id, binding.ToolPrefix),
		tags:           slices.Clone(binding.Tags),
		keywords:       slices.Clone(binding.Keywords),
		module:         binding.Module,
		rawDesc:        desc,
		desc:           effDesc,
		scopes:         scopes,
		effectiveTools: effTools,
	}, nil
}

func validateHostModuleDescribe(id string, desc abi.DescribeResponse) error {
	seenTools := make(map[string]struct{}, len(desc.Tools))
	for _, tool := range desc.Tools {
		if strings.TrimSpace(tool.Name) == "" {
			return fmt.Errorf("host module %q declares tool with empty name", id)
		}
		if _, dup := seenTools[tool.Name]; dup {
			return fmt.Errorf("host module %q declares duplicate tool %q", id, tool.Name)
		}
		seenTools[tool.Name] = struct{}{}
		if err := validateHostToolScopes(id, tool); err != nil {
			return err
		}
	}
	return nil
}

func validateHostToolScopes(modID string, tool abi.ToolSpec) error {
	if len(tool.Scopes) == 0 {
		return fmt.Errorf("host module %q tool %q must declare at least one scope", modID, tool.Name)
	}
	reqSeen := make(map[string]struct{}, len(tool.Scopes))
	for _, s := range tool.Scopes {
		if err := abi.ValidateScope(s); err != nil {
			return fmt.Errorf("host module %q tool %q invalid scope %q: %w", modID, tool.Name, s, err)
		}
		if _, dup := reqSeen[s]; dup {
			return fmt.Errorf("host module %q tool %q duplicate scope %q", modID, tool.Name, s)
		}
		reqSeen[s] = struct{}{}
	}
	optSeen := make(map[string]struct{}, len(tool.OptionalScopes))
	for _, opt := range tool.OptionalScopes {
		if err := abi.ValidateScope(opt); err != nil {
			return fmt.Errorf("host module %q tool %q invalid optional scope %q: %w", modID, tool.Name, opt, err)
		}
		if _, dup := optSeen[opt]; dup {
			return fmt.Errorf("host module %q tool %q duplicate optional scope %q", modID, tool.Name, opt)
		}
		if _, overlap := reqSeen[opt]; overlap {
			return fmt.Errorf("host module %q tool %q optional scope %q duplicates required scope", modID, tool.Name, opt)
		}
		optSeen[opt] = struct{}{}
	}
	return nil
}
