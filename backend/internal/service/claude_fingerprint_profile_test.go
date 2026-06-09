package service

import (
	"strings"
	"testing"
)

func TestGenerateClaudeFingerprintProfile(t *testing.T) {
	account := &Account{
		ID:       1,
		Name:     "alice@example.com",
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
	}
	profile, err := GenerateClaudeFingerprintProfile(account)
	if err != nil {
		t.Fatalf("GenerateClaudeFingerprintProfile() error = %v", err)
	}
	if err := ValidateClaudeFingerprintProfile(profile); err != nil {
		t.Fatalf("ValidateClaudeFingerprintProfile() error = %v", err)
	}
	if got := len(profile.DeviceID); got != 64 {
		t.Fatalf("device id length = %d, want 64", got)
	}
	if profile.Email != "alice@example.com" {
		t.Fatalf("email = %q, want account email", profile.Email)
	}
	if profile.Headers["User-Agent"] == "" {
		t.Fatal("expected user-agent header")
	}
	if fp := profile.ToFingerprint(); fp == nil || fp.ClientID != profile.DeviceID {
		t.Fatalf("fingerprint client id not derived from profile")
	}
}

func TestGetClaudeFingerprintProfileFromExtra(t *testing.T) {
	profile, err := GenerateClaudeFingerprintProfile(&Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth})
	if err != nil {
		t.Fatal(err)
	}
	account := &Account{
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Extra: map[string]any{
			ClaudeFingerprintProfileExtraKey: map[string]any{
				"version":    profile.Version,
				"device_id":  profile.DeviceID,
				"email":      profile.Email,
				"env":        profile.Env,
				"prompt_env": profile.PromptEnv,
				"process":    profile.Process,
				"headers":    profile.Headers,
				"created_at": profile.CreatedAt,
				"updated_at": profile.UpdatedAt,
			},
		},
	}
	got, exists, err := GetClaudeFingerprintProfile(account)
	if err != nil {
		t.Fatalf("GetClaudeFingerprintProfile() error = %v", err)
	}
	if !exists {
		t.Fatal("expected profile to exist")
	}
	if got.DeviceID != profile.DeviceID {
		t.Fatalf("device id = %q, want %q", got.DeviceID, profile.DeviceID)
	}
}

func TestSupportsClaudeFingerprint(t *testing.T) {
	if !SupportsClaudeFingerprint(&Account{Platform: PlatformAnthropic, Type: AccountTypeSetupToken}) {
		t.Fatal("expected anthropic setup-token to be supported")
	}
	if SupportsClaudeFingerprint(&Account{Platform: PlatformOpenAI, Type: AccountTypeOAuth}) {
		t.Fatal("expected openai account to be unsupported")
	}
	if SupportsClaudeFingerprint(&Account{Platform: PlatformAnthropic, Type: AccountTypeBedrock}) {
		t.Fatal("expected anthropic bedrock to be unsupported")
	}
}

func TestShouldUseClaudeRequestFingerprintDoesNotAffectOtherPlatforms(t *testing.T) {
	if shouldUseClaudeRequestFingerprint(&Account{Platform: PlatformOpenAI, Type: AccountTypeOAuth}) {
		t.Fatal("expected openai oauth to be ignored by claude fingerprint runtime")
	}
	if shouldUseClaudeRequestFingerprint(&Account{Platform: PlatformGemini, Type: AccountTypeOAuth}) {
		t.Fatal("expected gemini oauth to be ignored by claude fingerprint runtime")
	}
	if !shouldUseClaudeRequestFingerprint(&Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth}) {
		t.Fatal("expected anthropic oauth to use claude fingerprint runtime")
	}
}

// TestClaudeFingerprintDiversity 验证批量生成的指纹之间足够多样（不再是"N 个账号 3 张脸"），
// 这是降低批量账号被聚类识别风险的核心保证。
func TestClaudeFingerprintDiversity(t *testing.T) {
	const n = 200
	account := &Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth}

	deviceIDs := map[string]bool{}
	workingDirs := map[string]bool{}
	identities := map[string]bool{} // platform|arch|osversion|terminal|workingdir 的组合

	for i := 0; i < n; i++ {
		p, err := GenerateClaudeFingerprintProfile(account)
		if err != nil {
			t.Fatalf("generate #%d: %v", i, err)
		}
		deviceIDs[p.DeviceID] = true
		workingDirs[p.PromptEnv.WorkingDir] = true
		identities[strings.Join([]string{
			p.PromptEnv.Platform, p.EnvString("arch"), p.PromptEnv.OSVersion,
			p.EnvString("terminal"), p.PromptEnv.WorkingDir,
		}, "|")] = true
	}

	// device_id 必须全部唯一
	if len(deviceIDs) != n {
		t.Fatalf("device_id collisions: got %d unique out of %d", len(deviceIDs), n)
	}
	// 工作目录应高度多样（至少几十种），不能再是单一 /Users/user/project
	if len(workingDirs) < 50 {
		t.Fatalf("working dir not diverse enough: only %d unique out of %d", len(workingDirs), n)
	}
	// 整体身份组合应高度多样
	if len(identities) < 100 {
		t.Fatalf("identity combos not diverse enough: only %d unique out of %d", len(identities), n)
	}
}

// TestClaudeFingerprintSelfConsistent 验证每套生成的指纹内部自洽：
// 平台与 shell / OS Version / 工作目录路径风格匹配，版本绑定字段锁定真机值。
func TestClaudeFingerprintSelfConsistent(t *testing.T) {
	account := &Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth}
	for i := 0; i < 300; i++ {
		p, err := GenerateClaudeFingerprintProfile(account)
		if err != nil {
			t.Fatalf("generate #%d: %v", i, err)
		}
		plat := p.PromptEnv.Platform
		shell := p.PromptEnv.Shell
		os := p.PromptEnv.OSVersion
		wd := p.PromptEnv.WorkingDir

		switch plat {
		case "darwin":
			assertConsistent(t, plat, shell == "zsh", "shell should be zsh", shell)
			assertConsistent(t, plat, strings.HasPrefix(os, "Darwin"), "os version should be Darwin", os)
			assertConsistent(t, plat, strings.HasPrefix(wd, "/Users/"), "working dir should be /Users/", wd)
		case "linux":
			assertConsistent(t, plat, shell == "bash", "shell should be bash", shell)
			assertConsistent(t, plat, strings.HasPrefix(os, "Linux"), "os version should be Linux", os)
			assertConsistent(t, plat, strings.HasPrefix(wd, "/home/"), "working dir should be /home/", wd)
		case "win32":
			assertConsistent(t, plat, shell == "powershell", "shell should be powershell", shell)
			assertConsistent(t, plat, strings.HasPrefix(os, "Windows"), "os version should be Windows", os)
			assertConsistent(t, plat, strings.HasPrefix(wd, "C:\\Users\\"), "working dir should be C:\\Users\\", wd)
		default:
			t.Fatalf("unexpected platform %q (only darwin/linux/win32 are real)", plat)
		}

		// 版本绑定字段：必须锁定真机值，所有账号一致（不一致会被上游判第三方）
		if got := p.Headers["X-Stainless-Package-Version"]; got != "0.94.0" {
			t.Fatalf("package version drifted: %q", got)
		}
		if got := p.Headers["X-Stainless-Runtime"]; got != "node" {
			t.Fatalf("runtime drifted: %q", got)
		}
		if got := p.Headers["X-Stainless-Runtime-Version"]; got != "v24.3.0" {
			t.Fatalf("node version drifted: %q", got)
		}
		if got := p.EnvString("version"); got == "" {
			t.Fatal("cli version must be set")
		}
		// X-Stainless-OS 必须与平台匹配
		wantOS := map[string]string{"darwin": "MacOS", "linux": "Linux", "win32": "Windows"}[plat]
		if got := p.Headers["X-Stainless-OS"]; got != wantOS {
			t.Fatalf("platform %s: X-Stainless-OS = %q, want %q", plat, got, wantOS)
		}
	}
}

func assertConsistent(t *testing.T, platform string, ok bool, msg, got string) {
	t.Helper()
	if !ok {
		t.Fatalf("platform %s inconsistent: %s, got %q", platform, msg, got)
	}
}

// TestClaudeFingerprintPlatformFilter 验证平台过滤：
// 限定 win32 时必须全是 windows；限定 darwin+linux 时不会出现 win32；空表示全部随机。
func TestClaudeFingerprintPlatformFilter(t *testing.T) {
	acc := &Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth}

	// 只允许 win32
	for i := 0; i < 50; i++ {
		p, err := GenerateClaudeFingerprintProfile(acc, "win32")
		if err != nil {
			t.Fatal(err)
		}
		if p.PromptEnv.Platform != "win32" {
			t.Fatalf("win32-only filter produced %q", p.PromptEnv.Platform)
		}
	}

	// 允许 darwin + linux（不应出现 win32）
	for i := 0; i < 80; i++ {
		p, err := GenerateClaudeFingerprintProfile(acc, "darwin", "linux")
		if err != nil {
			t.Fatal(err)
		}
		if p.PromptEnv.Platform == "win32" {
			t.Fatalf("darwin+linux filter leaked win32")
		}
	}

	// 空过滤：退回全部随机，多次生成应能覆盖到非 win32（确保没被锁死）
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		p, err := GenerateClaudeFingerprintProfile(acc)
		if err != nil {
			t.Fatal(err)
		}
		seen[p.PromptEnv.Platform] = true
	}
	if len(seen) < 2 {
		t.Fatalf("empty filter should random across platforms, only saw %v", seen)
	}
}
