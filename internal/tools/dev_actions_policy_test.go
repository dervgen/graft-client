package tools

import "testing"

func TestValidateExplicitAllowedCommand(t *testing.T) {
	allowed := []string{"go", "pytest"}

	// Bare allowlisted command passes
	if err := validateExplicitAllowedCommand([]string{"go", "test", "./..."}, allowed); err != nil {
		t.Fatalf("expected allowlisted 'go' to pass, got %v", err)
	}

	// Non-allowlisted command (e.g. run_custom or package_publish) is rejected
	if err := validateExplicitAllowedCommand([]string{"npm", "pack", "--dry-run"}, allowed); err == nil {
		t.Fatalf("expected non-allowlisted 'npm' to be rejected")
	}

	// Relative wrapper scripts (./gradlew, ./mvnw) must NOT bypass explicit allowed_commands
	for _, wrapper := range []string{"./gradlew", `./mvnw`, "./custom.sh"} {
		if err := validateExplicitAllowedCommand([]string{wrapper, "build"}, allowed); err == nil {
			t.Fatalf("expected %q to be rejected when not in allowed_commands", wrapper)
		}
	}

	// Explicitly allowlisted wrapper passes (by bare name or ./name)
	if err := validateExplicitAllowedCommand([]string{"./gradlew", "test"}, []string{"go", "gradlew"}); err != nil {
		t.Fatalf("expected explicitly allowlisted gradlew to pass, got %v", err)
	}
	if err := validateExplicitAllowedCommand([]string{"./mvnw", "test"}, []string{"./mvnw"}); err != nil {
		t.Fatalf("expected explicitly allowlisted ./mvnw to pass, got %v", err)
	}

	// Path traversal in ./ prefix is always rejected
	if err := validateExplicitAllowedCommand([]string{"./../evil"}, []string{"evil", "./../evil"}); err == nil {
		t.Fatalf("expected path traversal ./../evil to be rejected")
	}
}
