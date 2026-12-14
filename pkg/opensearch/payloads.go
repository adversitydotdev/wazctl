package opensearch

// NewUserPayload is the request body for creating an OpenSearch internal user.
type NewUserPayload struct {
	Attributes              map[string]string `json:"attributes,omitempty"`
	BackendRoles            []string          `json:"backend_roles,omitempty"`
	OpendistroSecurityRoles []string          `json:"opendistro_security_roles,omitempty"`
	Password                string            `json:"password,omitempty"`
}
