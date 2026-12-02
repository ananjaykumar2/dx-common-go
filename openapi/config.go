package openapi

// Config holds configuration for OpenAPI spec loading and validation.
type Config struct {
	SpecPath          string `mapstructure:"spec_path"`
	SwaggerUIEnabled  bool   `mapstructure:"swagger_ui_enabled"`
	SwaggerUIPath     string `mapstructure:"swagger_ui_path"`
	ValidateRequests  bool   `mapstructure:"validate_requests"`
	ValidateResponses bool   `mapstructure:"validate_responses"`

	// ValidationDetail, when set, words the 400 for a failed request
	// validation from the validator's error (e.g. a Go port answering its
	// Java original's exact message). Nil keeps "request validation failed".
	ValidationDetail func(error) string `mapstructure:"-"`
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		SwaggerUIEnabled: true,
		SwaggerUIPath:    "/docs",
		ValidateRequests: true,
	}
}
