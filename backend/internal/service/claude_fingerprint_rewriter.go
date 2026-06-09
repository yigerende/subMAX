package service

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

var systemReminderBlockRe = regexp.MustCompile(`(?s)(<system-reminder>)(.*?)(</system-reminder>)`)

func RewriteClaudeFingerprintRequestBody(body []byte, profile *ClaudeFingerprintProfile) []byte {
	if len(body) == 0 || profile == nil {
		return body
	}
	NormalizeClaudeFingerprintProfile(profile)
	body = rewriteClaudeFingerprintMetadata(body, profile)
	body = rewriteClaudeFingerprintSystem(body, profile)
	body = rewriteClaudeFingerprintSystemReminders(body, profile)
	return body
}

func rewriteClaudeFingerprintMetadata(body []byte, profile *ClaudeFingerprintProfile) []byte {
	if profile.DeviceID == "" {
		return body
	}
	raw := strings.TrimSpace(gjson.GetBytes(body, "metadata.user_id").String())
	if raw == "" {
		return body
	}
	parsed := ParseMetadataUserID(raw)
	if parsed == nil {
		return body
	}
	version := profile.EnvString("version")
	if version == "" {
		version = ExtractCLIVersion(profile.Headers["User-Agent"])
	}
	next := FormatMetadataUserID(profile.DeviceID, parsed.AccountUUID, parsed.SessionID, version)
	if next == raw {
		return body
	}
	if updated, err := sjson.SetBytes(body, "metadata.user_id", next); err == nil {
		return updated
	}
	return body
}

func rewriteClaudeFingerprintSystem(body []byte, profile *ClaudeFingerprintProfile) []byte {
	system := gjson.GetBytes(body, "system")
	if !system.Exists() {
		return body
	}
	if system.Type == gjson.String {
		text := system.String()
		next := rewriteClaudeFingerprintPromptText(text, profile)
		if next != text {
			if updated, err := sjson.SetBytes(body, "system", next); err == nil {
				body = updated
			}
		}
		return body
	}
	if !system.IsArray() {
		return body
	}
	idx := 0
	system.ForEach(func(_, item gjson.Result) bool {
		if item.Type == gjson.String {
			text := item.String()
			next := rewriteClaudeFingerprintPromptText(text, profile)
			if next != text {
				if updated, err := sjson.SetBytes(body, fmt.Sprintf("system.%d", idx), next); err == nil {
					body = updated
				}
			}
			idx++
			return true
		}
		text := item.Get("text")
		if text.Exists() && text.Type == gjson.String {
			current := text.String()
			next := rewriteClaudeFingerprintPromptText(current, profile)
			if next != current {
				if updated, err := sjson.SetBytes(body, fmt.Sprintf("system.%d.text", idx), next); err == nil {
					body = updated
				}
			}
		}
		idx++
		return true
	})
	return body
}

func rewriteClaudeFingerprintSystemReminders(body []byte, profile *ClaudeFingerprintProfile) []byte {
	messages := gjson.GetBytes(body, "messages")
	if !messages.IsArray() {
		return body
	}
	msgIdx := 0
	messages.ForEach(func(_, msg gjson.Result) bool {
		content := msg.Get("content")
		if content.Type == gjson.String {
			text := content.String()
			next := rewriteClaudeFingerprintReminderText(text, profile)
			if next != text {
				if updated, err := sjson.SetBytes(body, fmt.Sprintf("messages.%d.content", msgIdx), next); err == nil {
					body = updated
				}
			}
			msgIdx++
			return true
		}
		if content.IsArray() {
			blockIdx := 0
			content.ForEach(func(_, block gjson.Result) bool {
				text := block.Get("text")
				if text.Exists() && text.Type == gjson.String {
					current := text.String()
					next := rewriteClaudeFingerprintReminderText(current, profile)
					if next != current {
						path := fmt.Sprintf("messages.%d.content.%d.text", msgIdx, blockIdx)
						if updated, err := sjson.SetBytes(body, path, next); err == nil {
							body = updated
						}
					}
				}
				blockIdx++
				return true
			})
		}
		msgIdx++
		return true
	})
	return body
}

func rewriteClaudeFingerprintReminderText(text string, profile *ClaudeFingerprintProfile) string {
	return systemReminderBlockRe.ReplaceAllStringFunc(text, func(block string) string {
		return rewriteClaudeFingerprintPromptText(block, profile)
	})
}

func rewriteClaudeFingerprintPromptText(text string, profile *ClaudeFingerprintProfile) string {
	if text == "" || profile == nil {
		return text
	}
	pe := profile.PromptEnv
	homePrefix := homePrefixFromWorkingDir(pe.WorkingDir)
	out := text
	if pe.Platform != "" {
		out = regexp.MustCompile(`Platform:\s*[^\n<]+`).ReplaceAllString(out, "Platform: "+pe.Platform)
	}
	if pe.Shell != "" {
		out = regexp.MustCompile(`Shell:\s*[^\n<]+`).ReplaceAllString(out, "Shell: "+pe.Shell)
	}
	if pe.OSVersion != "" {
		out = regexp.MustCompile(`OS Version:\s*[^\n<]+`).ReplaceAllString(out, "OS Version: "+pe.OSVersion)
	}
	if pe.WorkingDir != "" {
		out = regexp.MustCompile(`((?:Primary )?[Ww]orking directory:\s*)[^\n<]+`).ReplaceAllString(out, "${1}"+pe.WorkingDir)
		if homePrefix != "" {
			out = regexp.MustCompile(`/Users/[^/\s]+/|/home/[^/\s]+/`).ReplaceAllString(out, homePrefix)
			out = regexp.MustCompile(`C:\\Users\\[^\\\s]+\\`).ReplaceAllString(out, strings.ReplaceAll(homePrefix, "/", `\`))
		}
	}
	return out
}

func homePrefixFromWorkingDir(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	if strings.HasPrefix(dir, "/Users/") || strings.HasPrefix(dir, "/home/") {
		parts := strings.Split(dir, "/")
		if len(parts) >= 3 {
			return "/" + parts[1] + "/" + parts[2] + "/"
		}
	}
	lower := strings.ToLower(dir)
	if strings.HasPrefix(lower, `c:\users\`) {
		parts := strings.Split(dir, `\`)
		if len(parts) >= 3 {
			return parts[0] + `\` + parts[1] + `\` + parts[2] + `\`
		}
	}
	return dir
}
