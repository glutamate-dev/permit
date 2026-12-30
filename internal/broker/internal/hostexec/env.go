package hostexec

// AWS records the app ID in the user agent of each CloudTrail event, which
// tells requests sent by Permit from others made with the same login.
func Env(home string) []string {
	return []string{"HOME=" + home, "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true", "AWS_CLI_AUTO_PROMPT=off", "AWS_EC2_METADATA_DISABLED=true", "AWS_MAX_ATTEMPTS=2", "AWS_PAGER=", "AWS_SDK_UA_APP_ID=permit", "LC_ALL=en_US.UTF-8"}
}
