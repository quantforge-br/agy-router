package antigravity

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNewClientProfileIsValidUniqueAndMatchesOfficialUA(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	first, errFirst := NewClientProfile("auth-a", "a@example.com", true, now)
	if errFirst != nil {
		t.Fatalf("NewClientProfile first: %v", errFirst)
	}
	second, errSecond := NewClientProfile("auth-b", "b@example.com", false, now)
	if errSecond != nil {
		t.Fatalf("NewClientProfile second: %v", errSecond)
	}
	if errValidate := first.Validate(); errValidate != nil {
		t.Fatalf("first.Validate: %v", errValidate)
	}
	if errValidate := second.Validate(); errValidate != nil {
		t.Fatalf("second.Validate: %v", errValidate)
	}
	if first.InstallationID == second.InstallationID || first.InstallationUUID == second.InstallationUUID {
		t.Fatalf("installation IDs shared between profiles: %+v %+v", first, second)
	}
	if first.ProfileID == second.ProfileID {
		t.Fatalf("profile_id shared: %q", first.ProfileID)
	}
	if first.OAuthClient != OAuthClientUnified || second.OAuthClient != OAuthClientConsumer {
		t.Fatalf("oauth_client = %q/%q", first.OAuthClient, second.OAuthClient)
	}
	const wantUA = "antigravity/cli/1.6.6 (aidev_client; os_type=linux; arch=amd64; cl=1054886655; auth_method=consumer)"
	if got := first.UserAgent(); got != wantUA {
		t.Fatalf("UserAgent = %q, want %q", got, wantUA)
	}
	if got := DefaultCLIUserAgent(); got != wantUA {
		t.Fatalf("DefaultCLIUserAgent = %q, want %q", got, wantUA)
	}
}

func TestClientProfilePlatformDiversityTuples(t *testing.T) {
	seedTime := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	updatedAt := seedTime.Add(24 * time.Hour)
	linux, errLinux := NewClientProfile("auth-platform", "platform@example.com", true, seedTime)
	if errLinux != nil {
		t.Fatalf("NewClientProfile: %v", errLinux)
	}
	cases := []struct {
		name    string
		version string
		osType  string
		arch    string
		cl      string
		sha256  string
		wantUA  string
	}{
		{
			name:    "darwin_arm64",
			version: ApprovedCLIDarwinARM64Version,
			osType:  "darwin",
			arch:    "arm64",
			cl:      ApprovedCLIDarwinARM64Changelist,
			sha256:  ApprovedCLIDarwinARM64SHA256,
			wantUA:  "antigravity/cli/1.6.6 (aidev_client; os_type=darwin; arch=arm64; cl=1054886655; auth_method=consumer)",
		},
		{
			name:    "windows_amd64",
			version: ApprovedCLIWindowsAMD64Version,
			osType:  "windows",
			arch:    "amd64",
			cl:      ApprovedCLIWindowsAMD64Changelist,
			sha256:  ApprovedCLIWindowsAMD64SHA256,
			wantUA:  "antigravity/cli/1.6.6 (aidev_client; os_type=windows; arch=amd64; cl=1054886655; auth_method=consumer)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profile, errProfile := NewClientProfileForPlatform("auth-platform", "platform@example.com", true, tc.version, tc.osType, tc.arch, seedTime)
			if errProfile != nil {
				t.Fatalf("NewClientProfileForPlatform: %v", errProfile)
			}
			if errValidate := profile.Validate(); errValidate != nil {
				t.Fatalf("Validate: %v", errValidate)
			}
			if profile.CLIVersion != tc.version || profile.CL != tc.cl || profile.OSType != tc.osType ||
				profile.Arch != tc.arch || profile.PinnedReleaseSHA256 != tc.sha256 {
				t.Fatalf("unexpected approved tuple: %+v", profile)
			}
			if profile.UserAgent() != tc.wantUA {
				t.Fatalf("UserAgent = %q, want %q", profile.UserAgent(), tc.wantUA)
			}

			migrated, errMigrate := linux.WithPlatformRelease(tc.version, tc.osType, tc.arch, updatedAt)
			if errMigrate != nil {
				t.Fatalf("WithPlatformRelease: %v", errMigrate)
			}
			if migrated.ProfileID != linux.ProfileID ||
				migrated.InstallationID != linux.InstallationID ||
				migrated.InstallationUUID != linux.InstallationUUID ||
				migrated.MachineID != linux.MachineID ||
				migrated.GeneratedAt != linux.GeneratedAt ||
				migrated.OAuthClient != linux.OAuthClient {
				t.Fatalf("platform migration changed device identity: got %+v, seed %+v", migrated, linux)
			}
			if migrated.CLIVersion != tc.version || migrated.CL != tc.cl || migrated.OSType != tc.osType ||
				migrated.Arch != tc.arch || migrated.PinnedReleaseSHA256 != tc.sha256 ||
				migrated.UpdatedAt != updatedAt.Format(time.RFC3339) {
				t.Fatalf("platform migration did not update release tuple: %+v", migrated)
			}
			if errValidate := migrated.Validate(); errValidate != nil {
				t.Fatalf("migrated profile invalid: %v", errValidate)
			}
			if got := migrated.UserAgent(); got != tc.wantUA {
				t.Fatalf("migrated UserAgent = %q, want %q", got, tc.wantUA)
			}
		})
	}

	for _, tc := range []struct {
		name    string
		version string
		osType  string
		arch    string
	}{
		{name: "darwin_with_linux_only_release", version: PreviousApprovedCLIVersion, osType: "darwin", arch: "arm64"},
		{name: "linux_arm64_unapproved", version: ApprovedCLIVersion, osType: "linux", arch: "arm64"},
		{name: "windows_arm64_unapproved", version: ApprovedCLIWindowsAMD64Version, osType: "windows", arch: "arm64"},
		{name: "darwin_amd64_unapproved", version: ApprovedCLIDarwinARM64Version, osType: "darwin", arch: "amd64"},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if _, errRelease := linux.WithPlatformRelease(tc.version, tc.osType, tc.arch, updatedAt); !errors.Is(errRelease, ErrUnapprovedCLIRelease) {
				t.Fatalf("WithPlatformRelease(%s/%s/%s) error = %v, want ErrUnapprovedCLIRelease", tc.version, tc.osType, tc.arch, errRelease)
			}
		})
	}
}

func TestNewClientProfileForPlatformZeroTimeKeepsTimestampsConsistent(t *testing.T) {
	profile, errProfile := NewClientProfileForPlatform(
		"auth-zero-time", "zero@example.com", true,
		ApprovedCLIDarwinARM64Version, "darwin", "arm64", time.Time{})
	if errProfile != nil {
		t.Fatalf("NewClientProfileForPlatform: %v", errProfile)
	}
	if profile.GeneratedAt == "" || profile.GeneratedAt != profile.UpdatedAt {
		t.Fatalf("timestamps generated_at=%q updated_at=%q, want equal non-zero values", profile.GeneratedAt, profile.UpdatedAt)
	}
	if strings.HasPrefix(profile.UpdatedAt, "0001-01-01") {
		t.Fatalf("updated_at kept a zero timestamp: %q", profile.UpdatedAt)
	}
}

func TestPlanClientProfileDistributionDeterministicAndApproved(t *testing.T) {
	ids := make([]string, 0, 200)
	for i := 0; i < 200; i++ {
		ids = append(ids, fmt.Sprintf("account-%03d", i))
	}
	first, errFirst := PlanClientProfileDistribution(ids)
	if errFirst != nil {
		t.Fatalf("PlanClientProfileDistribution: %v", errFirst)
	}
	second, errSecond := PlanClientProfileDistribution(ids)
	if errSecond != nil {
		t.Fatalf("PlanClientProfileDistribution repeat: %v", errSecond)
	}
	if len(first) != len(ids) || !reflect.DeepEqual(first, second) {
		t.Fatal("distribution plan is not deterministic")
	}
	counts := map[string]int{}
	for index, assignment := range first {
		if assignment.AuthID != ids[index] {
			t.Fatalf("assignment[%d] authID = %q, want %q", index, assignment.AuthID, ids[index])
		}
		release, ok := findApprovedCLIProfileByPlatform(assignment.Version, assignment.OSType, assignment.Arch, assignment.AuthMethod)
		if !ok || release.cl != assignment.Changelist || release.releaseSHA256 != assignment.PinnedReleaseSHA256 {
			t.Fatalf("assignment is not an approved tuple: %+v", assignment)
		}
		counts[assignment.OSType+"/"+assignment.Arch]++
	}
	if counts["linux/amd64"] == 0 || counts["darwin/arm64"] == 0 || counts["windows/amd64"] == 0 {
		t.Fatalf("distribution plan did not cover all targets: %v", counts)
	}
	single, errSingle := PlanClientProfileDistribution([]string{ids[42]})
	if errSingle != nil || len(single) != 1 || !reflect.DeepEqual(single[0], first[42]) {
		t.Fatalf("single-ID plan = %+v, want %+v", single, first[42])
	}
	if _, errInvalid := PlanClientProfileDistribution([]string{"valid-id", "   "}); errInvalid == nil {
		t.Fatal("PlanClientProfileDistribution accepted an empty account ID")
	}
	if _, errInvalid := PlanClientProfileDistribution([]string{"duplicate-id", " duplicate-id "}); errInvalid == nil {
		t.Fatal("PlanClientProfileDistribution accepted a duplicate account ID")
	}
}

func TestEnsureClientProfileMetadataPreservesExistingProfile(t *testing.T) {
	metadata := map[string]any{"type": "antigravity"}
	first, changed, errEnsure := EnsureClientProfileMetadata(metadata, "auth-a", "a@example.com", false, time.Now())
	if errEnsure != nil {
		t.Fatalf("EnsureClientProfileMetadata: %v", errEnsure)
	}
	if !changed {
		t.Fatal("expected profile metadata to be added")
	}
	parsed, ok := ProfileForMetadata(metadata)
	if !ok {
		t.Fatal("ProfileForMetadata did not parse stored profile")
	}
	if parsed.ProfileID != first.ProfileID || parsed.InstallationID != first.InstallationID {
		t.Fatalf("stored profile differs: %+v vs %+v", parsed, first)
	}
	again, changedAgain, errAgain := EnsureClientProfileMetadata(metadata, "auth-a", "a@example.com", true, time.Now())
	if errAgain != nil || changedAgain {
		t.Fatalf("second ensure changed=%v err=%v", changedAgain, errAgain)
	}
	if again.InstallationID != first.InstallationID {
		t.Fatalf("profile mutated on second ensure: %+v", again)
	}
}

func TestParseClientProfileRejectsMalformedMetadata(t *testing.T) {
	if _, ok := ParseClientProfile(map[string]any{"client_profile": "not-an-object"}); ok {
		t.Fatal("string client_profile parsed unexpectedly")
	}
	if _, ok := ParseClientProfile(map[string]any{}); ok {
		t.Fatal("missing client_profile parsed unexpectedly")
	}
}

func TestClientProfileValidateRejectsIncompleteOrUnapprovedIdentity(t *testing.T) {
	valid, errProfile := NewClientProfile("auth-a", "a@example.com", false, time.Now())
	if errProfile != nil {
		t.Fatal(errProfile)
	}
	cases := map[string]func(*ClientProfile){
		"empty family":           func(p *ClientProfile) { p.Family = "" },
		"wrong family":           func(p *ClientProfile) { p.Family = "other" },
		"unapproved os":          func(p *ClientProfile) { p.OSType = "darwin" },
		"unapproved arch":        func(p *ClientProfile) { p.Arch = "arm64" },
		"wrong auth_method":      func(p *ClientProfile) { p.AuthMethod = "enterprise" },
		"missing release sha":    func(p *ClientProfile) { p.PinnedReleaseSHA256 = "" },
		"malformed release sha":  func(p *ClientProfile) { p.PinnedReleaseSHA256 = "not-a-sha" },
		"unapproved release sha": func(p *ClientProfile) { p.PinnedReleaseSHA256 = strings.Repeat("0", 64) },
		"missing installation":   func(p *ClientProfile) { p.InstallationID = "" },
		"empty profile id":       func(p *ClientProfile) { p.ProfileID = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			profile := valid
			mutate(&profile)
			if err := profile.Validate(); err == nil {
				t.Fatalf("Validate accepted invalid profile: %+v", profile)
			}
		})
	}
}

func TestClientProfileUserAgentRequiresValidProfile(t *testing.T) {
	profile, errProfile := NewClientProfile("auth-a", "a@example.com", false, time.Now())
	if errProfile != nil {
		t.Fatal(errProfile)
	}
	profile.Family = ""
	if ua, ok := ClientProfileUserAgent(map[string]any{"client_profile": profile}); ok || ua != "" {
		t.Fatalf("ClientProfileUserAgent accepted invalid profile: %q", ua)
	}
}

func TestClientProfileWithReleasePreservesDeviceIdentity(t *testing.T) {
	created := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	upgraded := created.Add(24 * time.Hour)
	current, errProfile := NewClientProfile("auth-a", "a@example.com", true, created)
	if errProfile != nil {
		t.Fatal(errProfile)
	}
	previous, errPrevious := current.WithRelease(PreviousApprovedCLIVersion, created)
	if errPrevious != nil {
		t.Fatalf("WithRelease(previous): %v", errPrevious)
	}
	if errValidate := previous.Validate(); errValidate != nil {
		t.Fatalf("previous release must stay approved: %v", errValidate)
	}
	const previousUA = "antigravity/cli/1.6.5 (aidev_client; os_type=linux; arch=amd64; cl=1054234221; auth_method=consumer)"
	if got := previous.UserAgent(); got != previousUA {
		t.Fatalf("previous UserAgent = %q, want %q", got, previousUA)
	}
	retained, errRetained := current.WithRelease(RetainedApprovedCLIVersion, created)
	if errRetained != nil {
		t.Fatalf("WithRelease(retained): %v", errRetained)
	}
	if errValidate := retained.Validate(); errValidate != nil {
		t.Fatalf("retained release must stay approved: %v", errValidate)
	}
	const retainedUA = "antigravity/cli/1.6.4 (aidev_client; os_type=linux; arch=amd64; cl=1051926885; auth_method=consumer)"
	if got := retained.UserAgent(); got != retainedUA {
		t.Fatalf("retained UserAgent = %q, want %q", got, retainedUA)
	}
	earliest, errEarliest := current.WithRelease("1.6.3", created)
	if errEarliest != nil {
		t.Fatalf("WithRelease(1.6.3): %v", errEarliest)
	}
	if errValidate := earliest.Validate(); errValidate != nil {
		t.Fatalf("1.6.3 must stay approved: %v", errValidate)
	}

	migrated, errMigrate := previous.WithRelease(ApprovedCLIVersion, upgraded)
	if errMigrate != nil {
		t.Fatalf("WithRelease(current): %v", errMigrate)
	}
	if errValidate := migrated.Validate(); errValidate != nil {
		t.Fatalf("migrated profile invalid: %v", errValidate)
	}
	want := previous
	want.CLIVersion = ApprovedCLIVersion
	want.CL = ApprovedCLIChangelist
	want.PinnedReleaseSHA256 = ApprovedReleaseSHA256
	want.UpdatedAt = upgraded.Format(time.RFC3339)
	if migrated != want {
		t.Fatalf("migration changed device identity:\n got %+v\nwant %+v", migrated, want)
	}
	migratedRetained, errMigrateRetained := retained.WithRelease(ApprovedCLIVersion, upgraded)
	if errMigrateRetained != nil {
		t.Fatalf("WithRelease(current) from retained: %v", errMigrateRetained)
	}
	if migratedRetained != want {
		t.Fatalf("retained migration changed device identity:\n got %+v\nwant %+v", migratedRetained, want)
	}
}

func TestClientProfileWithReleaseRejectsUnknownOrUnpinnedRelease(t *testing.T) {
	profile, errProfile := NewClientProfile("auth-a", "a@example.com", false, time.Now())
	if errProfile != nil {
		t.Fatal(errProfile)
	}
	for _, version := range []string{"", "9.9.9", LegacyApprovedCLIVersion} {
		if _, errRelease := profile.WithRelease(version, time.Now()); !errors.Is(errRelease, ErrUnapprovedCLIRelease) {
			t.Fatalf("WithRelease(%q) error = %v, want ErrUnapprovedCLIRelease", version, errRelease)
		}
	}
}

func TestClientProfileValidateRejectsMixedReleaseIdentity(t *testing.T) {
	profile, errProfile := NewClientProfile("auth-a", "a@example.com", false, time.Now())
	if errProfile != nil {
		t.Fatal(errProfile)
	}
	mixedDigest := profile
	mixedDigest.PinnedReleaseSHA256 = PreviousApprovedReleaseSHA256
	mixedChangelist := profile
	mixedChangelist.CL = PreviousApprovedCLIChangelist
	previousWithCurrentDigest := profile
	previousWithCurrentDigest.CLIVersion = PreviousApprovedCLIVersion
	previousWithCurrentDigest.CL = PreviousApprovedCLIChangelist
	retainedWithCurrentDigest := profile
	retainedWithCurrentDigest.CLIVersion = RetainedApprovedCLIVersion
	retainedWithCurrentDigest.CL = RetainedApprovedCLIChangelist
	for name, candidate := range map[string]ClientProfile{
		"current release with previous digest":     mixedDigest,
		"current release with previous changelist": mixedChangelist,
		"previous release with current digest":     previousWithCurrentDigest,
		"retained release with current digest":     retainedWithCurrentDigest,
	} {
		if errValidate := candidate.Validate(); errValidate == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
