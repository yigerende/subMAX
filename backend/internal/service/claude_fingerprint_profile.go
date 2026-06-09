package service

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
)

const ClaudeFingerprintProfileExtraKey = "claude_fingerprint_profile"

type ClaudeFingerprintProfile struct {
	Version   string                     `json:"version"`
	DeviceID  string                     `json:"device_id"`
	Email     string                     `json:"email"`
	Env       map[string]any             `json:"env"`
	PromptEnv ClaudeFingerprintPromptEnv `json:"prompt_env"`
	Process   ClaudeFingerprintProcess   `json:"process"`
	Headers   map[string]string          `json:"headers"`
	CreatedAt time.Time                  `json:"created_at"`
	UpdatedAt time.Time                  `json:"updated_at"`
}

type ClaudeFingerprintPromptEnv struct {
	Platform   string `json:"platform"`
	Shell      string `json:"shell"`
	OSVersion  string `json:"os_version"`
	WorkingDir string `json:"working_dir"`
}

type ClaudeFingerprintProcess struct {
	ConstrainedMemory int64 `json:"constrained_memory"`
	RSSRange          []int `json:"rss_range"`
	HeapTotalRange    []int `json:"heap_total_range"`
	HeapUsedRange     []int `json:"heap_used_range"`
}

func SupportsClaudeFingerprint(account *Account) bool {
	if account == nil || account.Platform != PlatformAnthropic {
		return false
	}
	switch account.Type {
	case AccountTypeOAuth, AccountTypeSetupToken, AccountTypeAPIKey, AccountTypeUpstream:
		return true
	default:
		return false
	}
}

func GetClaudeFingerprintProfile(account *Account) (*ClaudeFingerprintProfile, bool, error) {
	if account == nil || account.Extra == nil {
		return nil, false, nil
	}
	raw, ok := account.Extra[ClaudeFingerprintProfileExtraKey]
	if !ok || raw == nil {
		return nil, false, nil
	}

	var profile ClaudeFingerprintProfile
	switch v := raw.(type) {
	case ClaudeFingerprintProfile:
		profile = v
	case *ClaudeFingerprintProfile:
		if v == nil {
			return nil, false, nil
		}
		profile = *v
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, true, fmt.Errorf("marshal claude fingerprint profile: %w", err)
		}
		if err := json.Unmarshal(b, &profile); err != nil {
			return nil, true, fmt.Errorf("parse claude fingerprint profile: %w", err)
		}
	}
	NormalizeClaudeFingerprintProfile(&profile)
	return &profile, true, nil
}

func ValidateClaudeFingerprintProfile(profile *ClaudeFingerprintProfile) error {
	if profile == nil {
		return fmt.Errorf("profile is required")
	}
	NormalizeClaudeFingerprintProfile(profile)
	if len(profile.DeviceID) != 64 || !isLowerHex(profile.DeviceID) {
		return fmt.Errorf("device_id must be 64 lowercase hex characters")
	}
	if strings.TrimSpace(profile.EnvString("platform")) == "" {
		return fmt.Errorf("env.platform is required")
	}
	if strings.TrimSpace(profile.EnvString("arch")) == "" {
		return fmt.Errorf("env.arch is required")
	}
	if strings.TrimSpace(profile.EnvString("version")) == "" {
		return fmt.Errorf("env.version is required")
	}
	if strings.TrimSpace(profile.PromptEnv.Platform) == "" {
		return fmt.Errorf("prompt_env.platform is required")
	}
	if len(profile.Process.RSSRange) != 2 || len(profile.Process.HeapTotalRange) != 2 || len(profile.Process.HeapUsedRange) != 2 {
		return fmt.Errorf("process ranges must contain [min,max]")
	}
	return nil
}

func NormalizeClaudeFingerprintProfile(profile *ClaudeFingerprintProfile) {
	if profile == nil {
		return
	}
	profile.Version = strings.TrimSpace(profile.Version)
	if profile.Version == "" {
		profile.Version = "cc-gateway-profile/v1"
	}
	profile.DeviceID = strings.ToLower(strings.TrimSpace(profile.DeviceID))
	profile.Email = strings.TrimSpace(profile.Email)
	if profile.Env == nil {
		profile.Env = map[string]any{}
	}
	if profile.Headers == nil {
		profile.Headers = map[string]string{}
	}
	if profile.CreatedAt.IsZero() {
		profile.CreatedAt = time.Now().UTC()
	}
	if profile.UpdatedAt.IsZero() {
		profile.UpdatedAt = profile.CreatedAt
	}
	ensureClaudeFingerprintHeaders(profile)
}

func (p *ClaudeFingerprintProfile) EnvString(key string) string {
	if p == nil || p.Env == nil {
		return ""
	}
	if v, ok := p.Env[key]; ok && v != nil {
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}

func (p *ClaudeFingerprintProfile) ToFingerprint() *Fingerprint {
	if p == nil {
		return nil
	}
	NormalizeClaudeFingerprintProfile(p)
	return &Fingerprint{
		ClientID:                p.DeviceID,
		UserAgent:               p.Headers["User-Agent"],
		StainlessLang:           p.Headers["X-Stainless-Lang"],
		StainlessPackageVersion: p.Headers["X-Stainless-Package-Version"],
		StainlessOS:             p.Headers["X-Stainless-OS"],
		StainlessArch:           p.Headers["X-Stainless-Arch"],
		StainlessRuntime:        p.Headers["X-Stainless-Runtime"],
		StainlessRuntimeVersion: p.Headers["X-Stainless-Runtime-Version"],
		UpdatedAt:               p.UpdatedAt.Unix(),
	}
}

// claudeAllPlatforms 返回内置平台标识列表（darwin/linux/win32）。
func claudeAllPlatforms() []string {
	out := make([]string, 0, len(claudePlatformProfiles))
	for _, p := range claudePlatformProfiles {
		out = append(out, p.platform)
	}
	return out
}

// pickClaudePlatform 在 allowed 指定的平台范围内随机选一个平台基线。
// allowed 为空、或全部不匹配时，退回全部平台等概率随机（向后兼容）。
func pickClaudePlatform(allowed []string) claudePlatformProfile {
	if len(allowed) > 0 {
		allow := make(map[string]bool, len(allowed))
		for _, a := range allowed {
			allow[strings.ToLower(strings.TrimSpace(a))] = true
		}
		candidates := make([]claudePlatformProfile, 0, len(claudePlatformProfiles))
		for _, p := range claudePlatformProfiles {
			if allow[p.platform] {
				candidates = append(candidates, p)
			}
		}
		if len(candidates) > 0 {
			return candidates[randIntn(len(candidates))]
		}
	}
	return claudePlatformProfiles[randIntn(len(claudePlatformProfiles))]
}

// GenerateClaudeFingerprintProfile 为账号生成一套指纹。
// platforms 限定生成的平台范围（如 ["win32"] 或 ["darwin","win32"]）；
// 传 nil/空表示全部平台随机。
func GenerateClaudeFingerprintProfile(account *Account, platforms ...string) (*ClaudeFingerprintProfile, error) {
	deviceID, err := generateClaudeFingerprintHex(32)
	if err != nil {
		return nil, err
	}
	// 平台：在调用方指定的范围内随机（默认全部 darwin/linux/win32）。
	plat := pickClaudePlatform(platforms)

	// 平台内部的身份字段：逐账号随机，保证组合自洽（同平台才会搭在一起）。
	arch := randPick(plat.archChoices)
	osVersion := randPick(plat.osVersions)
	terminal := randPick(plat.terminals)
	mem := plat.memChoices[randIntn(len(plat.memChoices))]
	user := randPick(claudeFingerprintUsers)
	project := randPick(claudeFingerprintProjects)
	workingDir := plat.buildWorkingDir(user, project)

	now := time.Now().UTC()
	email := inferClaudeFingerprintEmail(account)
	profile := &ClaudeFingerprintProfile{
		Version:  "cc-gateway-profile/v1",
		DeviceID: deviceID,
		Email:    email,
		Env: map[string]any{
			// 身份字段（逐账号不同）
			"platform": plat.platform, "platform_raw": plat.platform, "arch": arch,
			"terminal": terminal, "package_managers": append([]string(nil), plat.pkgManagers...),
			"deployment_environment": "unknown-" + plat.platform,
			// 版本绑定字段（全账号统一的真机值，由 ensureClaudeFingerprintHeaders 兜底锁定）
			"node_version": "v24.3.0", "runtimes": []string{"node"},
			"is_running_with_bun": false, "is_ci": false, "is_claude_ai_auth": true,
			"version": claude.CLICurrentVersion, "version_base": claude.CLICurrentVersion,
			"vcs": "git",
		},
		PromptEnv: ClaudeFingerprintPromptEnv{
			Platform:   plat.platform,
			Shell:      plat.shell,
			OSVersion:  osVersion,
			WorkingDir: workingDir,
		},
		Process: ClaudeFingerprintProcess{
			ConstrainedMemory: mem,
			RSSRange:          append([]int(nil), plat.rssRange...),
			HeapTotalRange:    append([]int(nil), plat.heapTotal...),
			HeapUsedRange:     append([]int(nil), plat.heapUsed...),
		},
		Headers:   map[string]string{},
		CreatedAt: now,
		UpdatedAt: now,
	}
	ensureClaudeFingerprintHeaders(profile)
	return profile, nil
}

func ensureClaudeFingerprintHeaders(profile *ClaudeFingerprintProfile) {
	version := profile.EnvString("version")
	if version == "" {
		version = claude.CLICurrentVersion
		profile.Env["version"] = version
	}
	nodeVersion := profile.EnvString("node_version")
	if nodeVersion == "" {
		nodeVersion = "v24.3.0"
		profile.Env["node_version"] = nodeVersion
	}
	arch := profile.EnvString("arch")
	if arch == "" {
		arch = "arm64"
		profile.Env["arch"] = arch
	}
	platform := profile.EnvString("platform")
	if platform == "" {
		platform = "linux"
		profile.Env["platform"] = platform
	}
	osHeader := map[string]string{"darwin": "MacOS", "linux": "Linux", "win32": "Windows"}[platform]
	if osHeader == "" {
		osHeader = platform
	}
	defaults := map[string]string{
		"User-Agent":                  "claude-cli/" + version + " (external, cli)",
		"X-Stainless-Lang":            "js",
		"X-Stainless-Package-Version": "0.94.0",
		"X-Stainless-OS":              osHeader,
		"X-Stainless-Arch":            arch,
		"X-Stainless-Runtime":         "node",
		"X-Stainless-Runtime-Version": nodeVersion,
		"X-App":                       "cli",
	}
	for k, v := range defaults {
		if strings.TrimSpace(profile.Headers[k]) == "" {
			profile.Headers[k] = v
		}
	}
}

func inferClaudeFingerprintEmail(account *Account) string {
	if account != nil {
		for _, source := range []map[string]any{account.Extra, account.Credentials} {
			for _, key := range []string{"email", "email_address", "account_email", "anthropic_email"} {
				if source != nil {
					if s := strings.TrimSpace(fmt.Sprint(source[key])); strings.Contains(s, "@") {
						return s
					}
				}
			}
		}
		if s := strings.TrimSpace(account.Name); strings.Contains(s, "@") {
			return s
		}
	}
	return "user@example.com"
}

func generateClaudeFingerprintHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func isLowerHex(s string) bool {
	for _, ch := range s {
		if (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') {
			continue
		}
		return false
	}
	return true
}

// randIntn 返回 [0, n) 的无偏随机整数，基于 crypto/rand。
// n <= 0 时返回 0。失败时回退到 0（极罕见，不影响功能正确性）。
func randIntn(n int) int {
	if n <= 0 {
		return 0
	}
	max := big.NewInt(int64(n))
	v, err := rand.Int(rand.Reader, max)
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// randPick 从字符串切片中随机取一个元素，空切片返回空串。
func randPick(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return items[randIntn(len(items))]
}

// claudePlatformProfile 描述一个真实平台（macOS / Linux / Windows）的指纹基线，
// 以及该平台内部"会出网、且真人之间会不同"的字段的候选池。
//
// 设计要点（对齐 2.1.161 真机抓包 + sub2 多账号/一账号多人并发场景）：
//   - 版本绑定字段（node_version / package_version / runtime / CLI version）不在这里抖动，
//     而是由 ensureClaudeFingerprintHeaders 锁成全账号统一的真机值——同版本客户端本就一致，
//     抖动反而会造出"不可能组合"被上游判定为第三方。
//   - 身份字段（arch / OS 小版本 / 终端 / 用户名 / 项目名）逐账号随机组合，
//     且严格按平台分组，保证自洽（darwin 只会配 zsh + Darwin 版本，绝不会配出 powershell）。
type claudePlatformProfile struct {
	platform    string // darwin / linux / win32（platform_raw 同值）
	shell       string // 该平台 system prompt 中 Shell 字段
	archChoices []string
	osVersions  []string // system prompt 中 OS Version 字段（uname -sr 风格）
	terminals   []string
	pkgManagers []string
	rssRange    []int
	heapTotal   []int
	heapUsed    []int
	memChoices  []int64 // constrainedMemory 候选（物理内存档位）
}

// buildWorkingDir 按平台拼出符合该 OS 习惯的工作目录路径。
func (p claudePlatformProfile) buildWorkingDir(user, project string) string {
	switch p.platform {
	case "win32":
		return "C:\\Users\\" + user + "\\" + project
	case "darwin":
		return "/Users/" + user + "/" + project
	default: // linux
		return "/home/" + user + "/" + project
	}
}

var claudePlatformProfiles = []claudePlatformProfile{
	{
		platform:    "darwin",
		shell:       "zsh",
		archChoices: []string{"arm64", "arm64", "arm64", "x64"}, // Apple Silicon 为主，少量 Intel
		osVersions:  []string{"Darwin 23.5.0", "Darwin 23.6.0", "Darwin 24.1.0", "Darwin 24.2.0", "Darwin 24.3.0", "Darwin 24.4.0", "Darwin 24.5.0"},
		terminals:   []string{"iTerm2.app", "Apple_Terminal", "vscode", "WarpTerminal", "Hyper", "tmux"},
		pkgManagers: []string{"npm", "pnpm", "brew"},
		rssRange:    []int{210000000, 420000000},
		heapTotal:   []int{90000000, 180000000},
		heapUsed:    []int{45000000, 120000000},
		memChoices:  []int64{17179869184, 34359738368, 68719476736}, // 16 / 32 / 64 GB
	},
	{
		platform:    "linux",
		shell:       "bash",
		archChoices: []string{"x64", "x64", "x64", "arm64"},
		osVersions:  []string{"Linux 5.15.0-generic", "Linux 6.5.0-generic", "Linux 6.8.0-generic", "Linux 6.8.0-51-generic", "Linux 6.11.0-generic", "Linux 6.12.0-generic"},
		terminals:   []string{"vscode", "gnome-terminal", "tmux", "xterm-256color", "konsole", "screen"},
		pkgManagers: []string{"npm", "pnpm", "yarn"},
		rssRange:    []int{180000000, 360000000},
		heapTotal:   []int{80000000, 170000000},
		heapUsed:    []int{40000000, 110000000},
		memChoices:  []int64{8589934592, 17179869184, 34359738368}, // 8 / 16 / 32 GB
	},
	{
		platform:    "win32",
		shell:       "powershell",
		archChoices: []string{"x64", "x64", "x64", "arm64"},
		osVersions:  []string{"Windows_NT 10.0.19045", "Windows_NT 10.0.22000", "Windows_NT 10.0.22631", "Windows_NT 10.0.26100"},
		terminals:   []string{"Windows Terminal", "vscode", "cmd.exe", "powershell", "WarpTerminal"},
		pkgManagers: []string{"npm", "pnpm"},
		rssRange:    []int{220000000, 440000000},
		heapTotal:   []int{90000000, 190000000},
		heapUsed:    []int{45000000, 125000000},
		memChoices:  []int64{17179869184, 34359738368, 68719476736},
	},
}

// claudeFingerprintUsers / claudeFingerprintProjects 是用户名与项目名候选池。
// 用于 system prompt 中 Working directory 路径，避免所有账号都是 /Users/user/project 这种雷同特征。
var claudeFingerprintUsers = []string{
	"alex", "sarah", "mike", "chen", "wei", "james", "david", "emma", "ryan", "lucas",
	"nina", "kevin", "lily", "tom", "jack", "anna", "leo", "sam", "max", "zoe",
	"daniel", "grace", "peter", "ivan", "yang", "lin", "noah", "ella", "omar", "raj",
	"dev", "work", "admin", "coder", "user1", "jdoe", "msmith",
}

var claudeFingerprintProjects = []string{
	"api", "web", "backend", "app", "service", "dashboard", "server", "core", "platform",
	"admin", "gateway", "client", "demo", "project", "workspace", "code", "src", "main",
	"frontend", "mobile", "infra", "tools", "scripts", "data", "ml", "bot", "site",
	"my-app", "test-project", "playground", "sandbox", "repo", "monorepo",
}
