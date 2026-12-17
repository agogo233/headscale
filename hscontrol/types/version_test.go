package types

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestApplyBuildOverrides(t *testing.T) {
	origVersion, origCommit, origTime := buildVersion, buildCommit, buildTime
	t.Cleanup(func() {
		buildVersion, buildCommit, buildTime = origVersion, origCommit, origTime
	})

	t.Run("no overrides keeps detected values", func(t *testing.T) {
		buildVersion, buildCommit, buildTime = "", "", ""
		info := &VersionInfo{Version: "dev", Commit: "abc", BuildTime: "time"}
		applyBuildOverrides(info)
		require.Equal(t, "dev", info.Version)
		require.Equal(t, "abc", info.Commit)
		require.Equal(t, "time", info.BuildTime)
	})

	t.Run("overrides replace detected values", func(t *testing.T) {
		buildVersion = "v1.2.3"
		buildCommit = "def"
		buildTime = "2026-01-01T00:00:00Z"
		info := &VersionInfo{Version: "dev", Commit: "abc", BuildTime: "time"}
		applyBuildOverrides(info)
		require.Equal(t, "v1.2.3", info.Version)
		require.Equal(t, "def", info.Commit)
		require.Equal(t, "2026-01-01T00:00:00Z", info.BuildTime)
	})

	t.Run("partial override only replaces set fields", func(t *testing.T) {
		buildVersion, buildCommit, buildTime = "", "def", ""
		info := &VersionInfo{Version: "dev", Commit: "abc", BuildTime: "time"}
		applyBuildOverrides(info)
		require.Equal(t, "dev", info.Version)
		require.Equal(t, "def", info.Commit)
		require.Equal(t, "time", info.BuildTime)
	})
}
