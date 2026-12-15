package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ikozinov/mcp-wasi/internal/abi"
	"github.com/ikozinov/mcp-wasi/internal/policy"
)

// NewBuiltin constructs a built-in Go middleware implementation by name.
func NewBuiltin(name, instanceID string, stepConfig, mwDefConfig map[string]any) (Middleware, error) {
	merged, err := MergeConfigs(nil, mwDefConfig, stepConfig)
	if err != nil {
		return nil, fmt.Errorf("merge builtin %q config: %w", name, err)
	}
	switch name {
	case policy.BuiltinKillSwitch:
		return newKillSwitchMiddleware(instanceID, merged)
	default:
		return nil, fmt.Errorf("unsupported builtin middleware %q", name)
	}
}

type killSwitchConfig struct {
	ReadOnly bool   `json:"read_only"`
	Message  string `json:"message"`
}

type killSwitchMiddleware struct {
	instanceID  string
	fingerprint string
	cfg         killSwitchConfig
}

func newKillSwitchMiddleware(instanceID string, rawCfg json.RawMessage) (*killSwitchMiddleware, error) {
	var cfg killSwitchConfig
	if len(rawCfg) > 0 && string(rawCfg) != "null" {
		if err := json.Unmarshal(rawCfg, &cfg); err != nil {
			return nil, fmt.Errorf("decode kill_switch config: %w", err)
		}
	}
	if cfg.Message == "" {
		cfg.Message = "blocked by kill_switch: write and delete operations are currently disabled"
	}
	return &killSwitchMiddleware{
		instanceID:  instanceID,
		fingerprint: ComputeFingerprint("builtin:"+policy.BuiltinKillSwitch, rawCfg),
		cfg:         cfg,
	}, nil
}

func (k *killSwitchMiddleware) Name() string {
	return "builtin:" + policy.BuiltinKillSwitch
}

func (k *killSwitchMiddleware) InstanceID() string {
	return k.instanceID
}

func (k *killSwitchMiddleware) Hooks() []string {
	return []string{abi.MWHookPreCall}
}

func (k *killSwitchMiddleware) HasHook(hook string) bool {
	return hook == abi.MWHookPreCall
}

func (k *killSwitchMiddleware) Fingerprint() string {
	return k.fingerprint
}

func (k *killSwitchMiddleware) FilterTools(_ context.Context, _ abi.MWFilterToolsRequest) (abi.MWFilterToolsResponse, error) {
	return abi.MWFilterToolsResponse{}, errors.New("kill_switch does not implement filter_tools")
}

func (k *killSwitchMiddleware) PreCall(_ context.Context, env abi.MWCallEnvelope) (abi.MWVerdict, error) {
	if !k.cfg.ReadOnly {
		return abi.MWVerdict{Action: abi.MWActionContinue}, nil
	}
	allRead := len(env.EffectiveScopes) > 0
	for _, s := range env.EffectiveScopes {
		if !abi.IsReadScope(s) {
			allRead = false
			break
		}
	}
	if !allRead {
		return abi.MWVerdict{
			Action: abi.MWActionDeny,
			Reason: k.cfg.Message,
			Effects: &abi.MWEffects{
				Audit: map[string]string{
					"kill_switch": "denied",
					"tool":        env.Tool,
				},
			},
		}, nil
	}
	return abi.MWVerdict{Action: abi.MWActionContinue}, nil
}

func (k *killSwitchMiddleware) PostCall(_ context.Context, _ abi.MWCallEnvelope) (abi.MWVerdict, error) {
	return abi.MWVerdict{}, errors.New("kill_switch does not implement post_call")
}

func (k *killSwitchMiddleware) EnsureLatest(_ context.Context) (bool, error) {
	return false, nil
}

func (k *killSwitchMiddleware) Close(_ context.Context) error {
	return nil
}
