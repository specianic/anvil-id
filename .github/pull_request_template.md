## Summary

<!-- What does this change and why? -->

## Linked issue

<!-- Closes #123, or "none" for a small fix. Security fixes are coordinated privately (SECURITY.md). -->

## Tests

<!-- Which tests cover the change? For a security control: the negative test that proves it rejects
bad input, and its entry in scripts/check-security-tests.sh. -->

## Checklist

- [ ] `just ci` is green locally
- [ ] Tests added or updated (a negative test for every new or changed security check)
- [ ] Documentation updated (docs/, README, theme README) where behaviour changes
- [ ] `CHANGELOG.md` has a line under `Unreleased` for user-visible changes
- [ ] No secrets, keys, internal hostnames or personal data in code, tests or docs
