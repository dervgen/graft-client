package agent

import (
	"slices"
	"testing"
)

func TestExtractPermissionResourcesCoversPlan0034Fields(t *testing.T) {
	cases := []struct {
		name string
		tool string
		args map[string]any
		want []string
	}{
		{
			name: "github_release asset_path and tag_name",
			tool: "github_release",
			args: map[string]any{
				"action":     "upload_asset",
				"tag_name":   "v1.2.3",
				"asset_path": "./dist/../secrets/key.pem",
			},
			want: []string{"upload_asset", "v1.2.3", "secrets/key.pem"},
		},
		{
			name: "package_publish registry_url package_filter version",
			tool: "package_publish",
			args: map[string]any{
				"registry_url":   "https://registry.npmjs.org",
				"package_filter": "@dervgen/core",
				"version":        "1.9.0",
			},
			want: []string{"https://registry.npmjs.org", "@dervgen/core", "1.9.0"},
		},
		{
			name: "github_actions workflow",
			tool: "github_actions",
			args: map[string]any{
				"action":   "dispatch",
				"workflow": "deploy-prod.yml",
			},
			want: []string{"dispatch", "deploy-prod.yml"},
		},
		{
			name: "git_manage tag",
			tool: "git_manage",
			args: map[string]any{
				"action": "tag_delete",
				"tag":    "v1.0.0",
			},
			want: []string{"tag_delete", "v1.0.0"},
		},
		{
			name: "create_workdir workdir_id ro_mounts and worktrees",
			tool: "create_workdir",
			args: map[string]any{
				"workdir_id": "wd_1234567890ab",
				"repo_alias": "graft-server",
				"ro_mounts":  []any{"ws_graft_common:graft-common"},
				"worktrees": []any{
					map[string]any{
						"repo_alias":          "graft-client",
						"branch":              "feat/test",
						"source_workspace_id": "ws_graft_client",
					},
				},
			},
			want: []string{"wd_1234567890ab", "graft-server", "ws_graft_common:graft-common", "graft-client", "feat/test", "ws_graft_client"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractPermissionResources(tc.tool, tc.args)
			for _, w := range tc.want {
				if !slices.Contains(got, w) {
					t.Errorf("ExtractPermissionResources(%q) = %v, missing %q", tc.tool, got, w)
				}
			}
		})
	}
}
