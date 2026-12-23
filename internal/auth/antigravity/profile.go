package antigravity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
)

const (
	// ClientProfileSchemaVersion is the normative client_profile schema version.
	ClientProfileSchemaVersion = 1
	// ClientProfileFamily identifies the official CLI client family.
	ClientProfileFamily = "antigravity-cli"

	// Approved CLI release tuples measured from official binaries. Never invent a
	// version/changelist pair; add new tuples only after inspecting a binary.
	ApprovedCLIVersion    = "1.6.3"
	ApprovedCLIChangelist = "1050865876"
	ApprovedCLIOS         = "linux"
	ApprovedCLIArch       = "amd64"
	ApprovedCLIAuthMethod = "consumer"
	ApprovedReleaseSHA256 = "a62a01d46bbcd45ddc9a22cb67c187fcf1691158fb0a8eeb4b445146943c7feb"

	// LegacyApprovedCLIVersion/Changelist record the previously inspected binary.
	LegacyApprovedCLIVersion    = "1.5.28"
	LegacyApprovedCLIChangelist = "1040625269"
)

type approvedCLIProfile struct {
	version    string
	cl         string
	osType     string
	arch       string
	authMethod string
}

var approvedCLIProfiles = []approvedCLIProfile{
	{version: ApprovedCLIVersion, cl: ApprovedCLIChangelist, osType: ApprovedCLIOS, arch: ApprovedCLIArch, authMethod: ApprovedCLIAuthMethod},
	{version: LegacyApprovedCLIVersion, cl: LegacyApprovedCLIChangelist, osType: ApprovedCLIOS, arch: ApprovedCLIArch, authMethod: ApprovedCLIAuthMethod},
}

// ClientProfile is the persisted, non-secret client identity of one account.
type ClientProfile struct {
	SchemaVersion       int    `json:"schema_version"`
	Family              string `json:"family"`
	CLIVersion          string `json:"cli_version"`
	CL                  string `json:"cl"`
	OSType              string `json:"os_type"`
	Arch                string `json:"arch"`
	AuthMethod          string `json:"auth_method"`
	OAuthClient         string `json:"oauth_client"`
	InstallationID      string `json:"installation_id"`
	InstallationUUID    string `json:"installation_uuid"`
	MachineID           string `json:"machine_id"`
	ProfileID           string `json:"profile_id"`
	PinnedReleaseSHA256 string `json:"pinned_release_sha256"`
	GeneratedAt         string `json:"generated_at"`
	UpdatedAt           string `json:"updated_at"`
}

// DefaultCLIUserAgent returns the observed official agy v1.6.3 User-Agent.
func DefaultCLIUserAgent() string {
	return ClientProfile{
		CLIVersion: ApprovedCLIVersion,
		CL:         ApprovedCLIChangelist,
		OSType:     ApprovedCLIOS,
		Arch:       ApprovedCLIArch,
		AuthMethod: ApprovedCLIAuthMethod,
	}.UserAgent()
}

// UserAgent renders the official CLI User-Agent template for this profile.
func (p ClientProfile) UserAgent() string {
	version := strings.TrimSpace(p.CLIVersion)
	cl := strings.TrimSpace(p.CL)
	osType := strings.TrimSpace(p.OSType)
	arch := strings.TrimSpace(p.Arch)
	authMethod := strings.TrimSpace(p.AuthMethod)
	if version == "" || cl == "" || osType == "" || arch == "" || authMethod == "" {
		return ""
	}
	return fmt.Sprintf("antigravity/cli/%s (aidev_client; os_type=%s; arch=%s; cl=%s; auth_method=%s)", version, osType, arch, cl, authMethod)
}

// Validate reports whether the profile is structurally valid and uses an
// approved official release tuple.
func (p ClientProfile) Validate() error {
	if p.SchemaVersion != ClientProfileSchemaVersion {
		return fmt.Errorf("schema_version must be %d", ClientProfileSchemaVersion)
	}
	if p.Family != ClientProfileFamily {
		return fmt.Errorf("family must be %q", ClientProfileFamily)
	}
	if !isApprovedCLIProfile(p.CLIVersion, p.CL, p.OSType, p.Arch, p.AuthMethod) {
		return fmt.Errorf("unapproved CLI profile tuple %q/%q/%q/%q/%q", p.CLIVersion, p.CL, p.OSType, p.Arch, p.AuthMethod)
	}
	releaseSHA := strings.ToLower(strings.TrimSpace(p.PinnedReleaseSHA256))
	if !pinSHA256Pattern.MatchString(releaseSHA) {
		return fmt.Errorf("pinned_release_sha256 must be 64 lowercase hex characters")
	}
	if strings.TrimSpace(p.CLIVersion) == ApprovedCLIVersion && releaseSHA != ApprovedReleaseSHA256 {
		return fmt.Errorf("pinned_release_sha256 %q does not match approved release", p.PinnedReleaseSHA256)
	}
	switch strings.ToLower(strings.TrimSpace(p.OAuthClient)) {
	case OAuthClientUnified, OAuthClientConsumer, "legacy":
	default:
		return fmt.Errorf("unsupported oauth_client %q", p.OAuthClient)
	}
	if !isUUIDv4(p.InstallationID) {
		return fmt.Errorf("installation_id must be a UUID")
	}
	if !isUUIDv4(p.InstallationUUID) {
		return fmt.Errorf("installation_uuid must be a UUID")
	}
	if strings.TrimSpace(p.ProfileID) == "" {
		return fmt.Errorf("profile_id is required")
	}
	return nil
}

func isApprovedCLIProfile(version, cl, osType, arch, authMethod string) bool {
	version = strings.TrimSpace(version)
	cl = strings.TrimSpace(cl)
	osType = strings.TrimSpace(osType)
	arch = strings.TrimSpace(arch)
	authMethod = strings.TrimSpace(authMethod)
	for _, profile := range approvedCLIProfiles {
		if version == profile.version && cl == profile.cl && osType == profile.osType && arch == profile.arch && authMethod == profile.authMethod {
			return true
		}
	}
	return false
}

var pinSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func isUUIDv4(raw string) bool {
	raw = strings.TrimSpace(raw)
	if len(raw) != 36 {
		return false
	}
	if raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
		return false
	}
	hexOnly := raw[0:8] + raw[9:13] + raw[14:18] + raw[19:23] + raw[24:36]
	if _, errDecode := hex.DecodeString(hexOnly); errDecode != nil {
		return false
	}
	if strings.ToLower(raw[14:15]) != "4" {
		return false
	}
	switch strings.ToLower(raw[19:20]) {
	case "8", "9", "a", "b":
		return true
	default:
		return false
	}
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, errRead := rand.Read(b[:]); errRead != nil {
		return "", errRead
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ParseClientProfile extracts the persisted client_profile from auth metadata.
func ParseClientProfile(metadata map[string]any) (ClientProfile, bool) {
	if len(metadata) == 0 {
		return ClientProfile{}, false
	}
	raw, ok := metadata["client_profile"]
	if !ok || raw == nil {
		return ClientProfile{}, false
	}
	var profile ClientProfile
	switch typed := raw.(type) {
	case ClientProfile:
		profile = typed
	case *ClientProfile:
		if typed == nil {
			return ClientProfile{}, false
		}
		profile = *typed
	case map[string]any:
		encoded, errMarshal := json.Marshal(typed)
		if errMarshal != nil {
			return ClientProfile{}, false
		}
		if errUnmarshal := json.Unmarshal(encoded, &profile); errUnmarshal != nil {
			return ClientProfile{}, false
		}
	default:
		encoded, errMarshal := json.Marshal(typed)
		if errMarshal != nil {
			return ClientProfile{}, false
		}
		if errUnmarshal := json.Unmarshal(encoded, &profile); errUnmarshal != nil {
			return ClientProfile{}, false
		}
	}
	if strings.TrimSpace(profile.CLIVersion) == "" || strings.TrimSpace(profile.CL) == "" ||
		strings.TrimSpace(profile.OSType) == "" || strings.TrimSpace(profile.Arch) == "" ||
		strings.TrimSpace(profile.AuthMethod) == "" {
		return ClientProfile{}, false
	}
	return profile, true
}

// ClientProfileUserAgent returns the profile User-Agent when a valid profile is
// present on metadata.
func ClientProfileUserAgent(metadata map[string]any) (string, bool) {
	profile, ok := ProfileForMetadata(metadata)
	if !ok {
		return "", false
	}
	ua := profile.UserAgent()
	if ua == "" {
		return "", false
	}
	return ua, true
}

// NewClientProfile generates a unique profile for one account. oauthClient
// selects unified vs legacy consumer OAuth metadata.
func NewClientProfile(authID, email string, unified bool, now time.Time) (ClientProfile, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	installationID, errID := newUUIDv4()
	if errID != nil {
		return ClientProfile{}, errID
	}
	installationUUID, errUUID := newUUIDv4()
	if errUUID != nil {
		return ClientProfile{}, errUUID
	}
	oauthClient := OAuthClientConsumer
	if unified {
		oauthClient = OAuthClientUnified
	}
	seed := strings.TrimSpace(authID)
	if seed == "" {
		seed = strings.TrimSpace(email)
	}
	if seed == "" {
		seed = installationID
	}
	sum := sha256.Sum256([]byte("agy-client-profile-v1\x00" + seed + "\x00" + installationID))
	return ClientProfile{
		SchemaVersion:       ClientProfileSchemaVersion,
		Family:              ClientProfileFamily,
		CLIVersion:          ApprovedCLIVersion,
		CL:                  ApprovedCLIChangelist,
		OSType:              ApprovedCLIOS,
		Arch:                ApprovedCLIArch,
		AuthMethod:          ApprovedCLIAuthMethod,
		OAuthClient:         oauthClient,
		InstallationID:      installationID,
		InstallationUUID:    installationUUID,
		MachineID:           "",
		ProfileID:           "agp-" + hex.EncodeToString(sum[:6]),
		PinnedReleaseSHA256: ApprovedReleaseSHA256,
		GeneratedAt:         now.UTC().Format(time.RFC3339),
		UpdatedAt:           now.UTC().Format(time.RFC3339),
	}, nil
}

// EnsureClientProfileMetadata adds a generated profile to metadata when none is
// present. It returns the resulting profile and whether metadata was changed.
func EnsureClientProfileMetadata(metadata map[string]any, authID, email string, unified bool, now time.Time) (ClientProfile, bool, error) {
	if profile, ok := ParseClientProfile(metadata); ok && profile.Validate() == nil {
		return profile, false, nil
	}
	profile, errProfile := NewClientProfile(authID, email, unified, now)
	if errProfile != nil {
		return ClientProfile{}, false, errProfile
	}
	if metadata == nil {
		return profile, false, fmt.Errorf("metadata map is required")
	}
	encoded, errMarshal := json.Marshal(profile)
	if errMarshal != nil {
		return ClientProfile{}, false, errMarshal
	}
	var asMap map[string]any
	if errUnmarshal := json.Unmarshal(encoded, &asMap); errUnmarshal != nil {
		return ClientProfile{}, false, errUnmarshal
	}
	metadata["client_profile"] = asMap
	return profile, true, nil
}

// ProfileForMetadata returns the profile stored in metadata, if valid.
func ProfileForMetadata(metadata map[string]any) (ClientProfile, bool) {
	profile, ok := ParseClientProfile(metadata)
	if !ok || profile.Validate() != nil {
		return ClientProfile{}, false
	}
	return profile, true
}
