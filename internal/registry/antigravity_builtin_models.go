package registry

import "strings"

// WithAntigravityBuiltins upserts the Antigravity v1.6.3 model descriptors
// observed from the official CLI fetchAvailableModels catalog. These built-ins
// keep /v1/models and route matching aligned even before remote catalog updates
// or per-account capability probes complete.
func WithAntigravityBuiltins(models []*ModelInfo) []*ModelInfo {
	builtins := antigravityBuiltinModels()
	if len(builtins) == 0 {
		return models
	}
	existing := make(map[string]struct{}, len(models))
	for _, model := range models {
		if model == nil {
			continue
		}
		if id := strings.ToLower(strings.TrimSpace(model.ID)); id != "" {
			existing[id] = struct{}{}
		}
	}
	out := append([]*ModelInfo(nil), models...)
	for _, model := range builtins {
		if model == nil {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(model.ID))
		if id == "" {
			continue
		}
		if _, ok := existing[id]; ok {
			continue
		}
		existing[id] = struct{}{}
		out = append(out, cloneModelInfo(model))
	}
	return out
}

func antigravityBuiltinModel(id, displayName string, levels []string, webSearch bool, imageOutput bool) *ModelInfo {
	info := &ModelInfo{
		ID:                        id,
		Object:                    "model",
		OwnedBy:                   "antigravity",
		Type:                      "antigravity",
		DisplayName:               displayName,
		Name:                      id,
		Description:               displayName,
		ContextLength:             1048576,
		InputTokenLimit:           1048576,
		OutputTokenLimit:          65536,
		MaxCompletionTokens:       65536,
		SupportedInputModalities:  []string{"text", "image", "audio", "video"},
		SupportedOutputModalities: []string{"text"},
	}
	if imageOutput {
		info.SupportedOutputModalities = []string{"text", "image"}
	}
	if len(levels) > 0 {
		info.Thinking = &ThinkingSupport{Min: 1, Max: 65535, DynamicAllowed: true, Levels: append([]string(nil), levels...)}
	}
	if webSearch {
		info.SupportsWebSearch = true
		web := true
		info.NativeCapabilities = &NativeCapabilities{WebSearch: &web}
	}
	return info
}

func antigravityBuiltinModels() []*ModelInfo {
	geminiLevels := []string{"low", "medium", "high", "xhigh"}
	geminiThree := []string{"low", "medium", "high"}
	return []*ModelInfo{
		antigravityBuiltinModel("gemini-4-carbon-low", "gemini-4-carbon-low", geminiThree, true, false),
		antigravityBuiltinModel("gemini-4-carbon-medium", "gemini-4-carbon-medium", geminiThree, true, false),
		antigravityBuiltinModel("gemini-4-carbon-high", "gemini-4-carbon-high", geminiThree, true, false),
		antigravityBuiltinModel("gemini-4-neon-low", "gemini-4-neon-low", geminiLevels, true, false),
		antigravityBuiltinModel("gemini-4-neon-medium", "gemini-4-neon-medium", geminiLevels, true, false),
		antigravityBuiltinModel("gemini-4-neon-high", "gemini-4-neon-high", geminiLevels, true, false),
		antigravityBuiltinModel("gemini-4-neon-xhigh", "gemini-4-neon-xhigh", geminiLevels, true, false),
		antigravityBuiltinModel("gemini-4-argon-high", "gemini-4-argon-high", geminiThree, true, false),
	}
}
