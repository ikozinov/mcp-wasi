package bundle

// SchemaVersion is the supported manifest schema version.
const SchemaVersion = "1"

// SupportedAlgorithm is the signature algorithm for .mcpw bundles.
const SupportedAlgorithm = "ed25519"

// Manifest describes a signed .mcpw module bundle (manifest.yaml).
type Manifest struct {
	SchemaVersion string       `yaml:"schema_version"`
	Name          string       `yaml:"name"`
	Version       string       `yaml:"version"`
	ABIVersion    uint32       `yaml:"abi_version"`
	WasmSHA256    string       `yaml:"wasm_sha256"`
	BuiltAt       string       `yaml:"built_at"`
	Capabilities  Capabilities `yaml:"capabilities,omitempty"`
}

// Capabilities declares all host permissions required or optionally used by the module.
type Capabilities struct {
	HTTP      HTTPCapability      `yaml:"http,omitempty"`
	Config    ConfigCapability    `yaml:"config,omitempty"`
	Secrets   SecretsCapability   `yaml:"secrets,omitempty"`
	FS        FSCapability        `yaml:"fs,omitempty"`
	Tools     ToolsCapability     `yaml:"tools,omitempty"`
	Resources ResourcesCapability `yaml:"resources,omitempty"`
}

// ToolsCapability declares the complete inventory of scopes that tools in this module may use.
type ToolsCapability struct {
	Scopes []string `yaml:"scopes,omitempty"`
}

// HTTPCapability declares allowed domains, config-bound self-hosted domains, and auth profiles.
type HTTPCapability struct {
	Domains          []string `yaml:"domains,omitempty"`
	DomainFromConfig []string `yaml:"domain_from_config,omitempty"`
	AuthProfiles     []string `yaml:"auth_profiles,omitempty"`
}

// ConfigCapability declares required and optional non-secret config keys.
type ConfigCapability struct {
	Required []string `yaml:"required,omitempty"`
	Optional []string `yaml:"optional,omitempty"`
}

// SecretsCapability declares secret keys explicitly requiring guest exposure.
type SecretsCapability struct {
	ExposeToGuest []string `yaml:"expose_to_guest,omitempty"`
}

// FSCapability declares filesystem preopen mounts.
type FSCapability struct {
	Mounts []FSMountCapability `yaml:"mounts,omitempty"`
}

// FSMountCapability declares a single guest mount requirement.
type FSMountCapability struct {
	GuestPath string `yaml:"guest_path"`
	Mode      string `yaml:"mode"`
	Optional  bool   `yaml:"optional,omitempty"`
}

// ResourcesCapability declares recommended runtime resources.
type ResourcesCapability struct {
	RecommendedMemoryMB uint32 `yaml:"recommended_memory_mb,omitempty"`
}

// Signature represents manifest.sig inside a .mcpw archive.
type Signature struct {
	KeyID           string `yaml:"key_id"`
	Algorithm       string `yaml:"algorithm"`
	SignatureBase64 string `yaml:"signature_base64"`
}
