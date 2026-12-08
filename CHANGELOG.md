# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.3.0] - 2026-12-08

### Added
- Test run (`$testRun`, `$testRunProducts`, `$testRunMaxProducts`) to limit the run to a few products and log every planned change.
- Safety thresholds (`$grantThreshold`, `$revokeThreshold`): the run is blocked when the number of planned grants or revokes reaches the threshold (with `$dryRun = $true` only a warning is logged).
- `$onlyEnabledProducts` and `$checkProductActions` settings.
- Check that the Entra ID connection settings are configured before the run starts.

### Changed
- Restructured to the standard task layout: a single try/catch with an action message, `Write-StatusMessage` and `Write-SummaryMessage` logging, and one result message (Success, Warning or Failed).
- Performance: users, groups and productassignments are resolved in memory with hashtables instead of repeated `Where-Object` filters, and the members are only queried for the Entra ID groups of the products in scope.
- `$dryRun` now defaults to `$true`. Set it to `$false` to actually grant and revoke productassignments.
- Errors are always logged (not only with verbose logging). Entra ID (Microsoft Graph) errors now show the message of the error.
- The SKU prefix and group are validated per product. Products with an invalid SKU are skipped instead of failing the whole task.

### Fixed
- Products without an existing Entra ID group are skipped, so productassignments are never revoked because of a missing group.
- Soft-deleted HelloID users and returned productassignments are ignored.
- Duplicate dry-run status messages (the second message is now the summary).
## [2.2.0] - 2026-11-23

### Changed
- HelloID API connection variables (`$helloIDPortalBaseUrl`, `$helloIDPortalApiKey`, `$helloIDPortalApiSecret`) are now set by default from the HelloID default global variables (`$portalBaseUrl`, `$portalApiKey`, `$portalApiSecret`).
- Aligned the Entra ID groups query with the `HelloID-SA-Sync-EntraID-Groups-To-Products` sync script, so both scripts behave the same.
- `$entraIDGroupsSearchFilter` is now a `$filter` expression (for example `startswith(displayName,'department_')`) instead of a `$search` expression. It is combined with `and` to the base group filter, and the base group filters are now wrapped in parentheses. Existing `$search=...` values must be converted to a `$filter` expression.

### Fixed
- When the members of an Entra ID group could not be queried (for example due to throttling), the group was treated as empty and all existing productassignments of its product were revoked. Such groups are now skipped, no productassignments are changed for their products, and the task is reported as failed in the summary while all other products are still processed.
- Product ID missing in the error message when querying product actions fails.
- Corrected remaining references to AD in names and messages (Entra ID).

## [2.1.1] - 2026-11-23

### Changed
- README: updated the best practice synchronization frequency warning. Run once; if scheduled, maximum once per month.

## [2.1.0] - 2026-05-28

### Changed
- Secret authentication to certificate authentication
- Default correlation changed to `userPrincipalName` and `userName` for linking users.

### Added
- Added support for comment [#2](https://github.com/Tools4everBV/HelloID-Conn-SA-Sync-EntraID-Groupmemberships-To-SelfService-Productassignments/issues/2)

## [2.0.2] - 2025-11-06

### Fixed
- Hotfix: removed auditlog for each product

## [1.0.0] - 2023-06-20
Initial commit with base functionality

