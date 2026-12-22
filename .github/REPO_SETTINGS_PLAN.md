# GitHub repository settings plan for careygold/GetM365StaleGuests

Status: PREPARED LOCALLY ONLY. Nothing here has been applied. Apply only after Carey confirms
which codebase (private SaaS app vs. public PowerShell script) belongs in careygold/GetM365StaleGuests,
and only with Carey's explicit approval.

## 1. Branch ruleset for main

Payload: `.github/main-branch-ruleset.json` (PowerShell repo variant)

    gh api --method POST repos/careygold/GetM365StaleGuests/rulesets --input .github/main-branch-ruleset.json

Verify:

    gh api repos/careygold/GetM365StaleGuests/rulesets
    gh api repos/careygold/GetM365StaleGuests/rules/branches/main

Rules included:
- Pull request required: 1 approval, dismiss stale approvals on push, Code Owner review required, conversation resolution required. Allowed merge methods: squash, rebase.
- Required status checks (strict, branch must be up to date). Check names are the workflow job `name:` values; see the JSON for the exact list.
- Block branch deletion, block force pushes (non_fast_forward), require linear history.
- No bypass actors.

Required status checks only become selectable after each workflow has run at least once on GitHub.
Push the initial commit, let CI run, then apply the ruleset.

### Caveats
- Single-owner repository: GitHub does not let an author approve their own pull request. With
  "1 approval + Code Owner review" and no bypass actors, Carey could not merge his own PRs.
  Options: (a) keep the PR requirement but set required_approving_review_count to 0 and
  require_code_owner_review to false until a second trusted reviewer exists; or
  (b) add Carey as a bypass actor in "pull request" mode only. Decide before applying.
- Signed commits: every existing local commit in both repos is UNSIGNED (git log %G? = N).
  `required_signatures` is deliberately NOT included. Enabling it would block merging unsigned
  commits. Enable it later only after Carey configures commit signing (SSH or GPG signing key).
- Rulesets/branch protection on private repositories require GitHub Pro (or a paid org plan)
  for personal accounts. If unavailable, enable what the plan allows and rely on CI + review.

## 2. Repository security settings checklist

Settings -> Code security:
- [ ] Secret scanning: Enable (free for public repos; private repos need GitHub Secret Protection)
- [ ] Push protection: Enable
- [ ] Dependabot alerts: Enable
- [ ] Dependabot security updates: Enable
- [ ] Dependabot version updates: enabled by committing .github/dependabot.yml
- [ ] Private vulnerability reporting: Enable
- [ ] Code scanning: Semgrep runs in CI and fails the build; uploading SARIF to GitHub code scanning on private repos needs GitHub Code Security. CodeQL is optional for the same reason.

Settings -> General:
- [ ] Disable Wiki and Projects if unused
- [ ] Disable "Allow merge commits" (keep squash and/or rebase) to match linear history
- [ ] Keep the repository private until the hygiene flags in the hardening report are resolved

Settings -> Actions -> General:
- [ ] Workflow permissions: Read repository contents and packages permissions (read-only)
- [ ] Uncheck "Allow GitHub Actions to create and approve pull requests"
- [ ] Fork pull request workflows: require approval for all outside collaborators

API equivalents (verify availability on the account plan):

    gh api --method PUT repos/careygold/GetM365StaleGuests/vulnerability-alerts
    gh api --method PUT repos/careygold/GetM365StaleGuests/automated-security-fixes
    gh api --method PUT repos/careygold/GetM365StaleGuests/private-vulnerability-reporting
    gh api --method PATCH repos/careygold/GetM365StaleGuests -F has_wiki=false -F has_projects=false -F allow_merge_commit=false
    gh api --method PUT repos/careygold/GetM365StaleGuests/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false
    gh api --method PATCH repos/careygold/GetM365StaleGuests -f 'security_and_analysis[secret_scanning][status]=enabled' -f 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
