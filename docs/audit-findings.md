# Export and settings review

The original settings API silently ignored changes to the strict redaction allowlist. The form and JSON handlers now persist validated names. Tests in [c15_allowlist_test.go](../internal/web/c15_allowlist_test.go) and [c16_verify_test.go](../internal/web/c16_verify_test.go) cover the fix and rejection of control characters.

Settings updates use sequential writes. If a later write fails, an earlier setting can persist. Check settings again after a failed update and review the exported file before sharing it.

Strict mode masks recognized entities except allowlisted names. An identifier the importer missed can remain visible. The database and original files retain unredacted data.
