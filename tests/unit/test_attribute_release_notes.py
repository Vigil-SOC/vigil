from __future__ import annotations

import unittest
from typing import Any, Optional

from scripts import attribute_release_notes as arn


class FakeGitHubClient(arn.GitHubClient):
    def __init__(
        self,
        prs: Optional[dict[int, dict[str, Any]]] = None,
        issues: Optional[dict[int, dict[str, Any]]] = None,
        commits: Optional[dict[str, str]] = None,
        files: Optional[dict[tuple[str, str], tuple[str, str]]] = None,
    ) -> None:
        super().__init__(token="test-token")
        self.prs = prs or {}
        self.issues = issues or {}
        self.commits = commits or {}
        self.files = files or {}
        self.updated_pr_bodies: dict[int, str] = {}
        self.updated_files: list[tuple[str, str, str, str]] = []
        self.calls: list[tuple[str, Any]] = []

    def get_pr(self, repo: str, pr_number: int) -> dict[str, Any]:
        self.calls.append(("get_pr", pr_number))
        if pr_number not in self.prs:
            raise RuntimeError(f"HTTP 404 PR {pr_number}")
        return self.prs[pr_number]

    def get_issue(self, repo: str, issue_number: int) -> dict[str, Any]:
        self.calls.append(("get_issue", issue_number))
        if issue_number not in self.issues:
            raise RuntimeError(f"HTTP 404 issue {issue_number}")
        return self.issues[issue_number]

    def get_commit(self, repo: str, sha: str) -> dict[str, Any]:
        self.calls.append(("get_commit", sha))
        if sha not in self.commits:
            raise RuntimeError(f"HTTP 404 commit {sha}")
        return {"commit": {"message": self.commits[sha]}}

    def update_pr_body(self, repo: str, pr_number: int, body: str) -> None:
        self.updated_pr_bodies[pr_number] = body

    def get_file(self, repo: str, path: str, ref: str) -> Optional[tuple[str, str]]:
        return self.files.get((path, ref))

    def update_file(
        self,
        repo: str,
        path: str,
        branch: str,
        content: str,
        sha: str,
        message: str,
    ) -> None:
        self.updated_files.append((path, branch, content, message))


class ParseHelpersTest(unittest.TestCase):
    def test_parse_requested_by_formats(self) -> None:
        self.assertEqual(
            arn.parse_requested_by(
                "Requested-by: rmsferreira <22968643+rmsferreira@users.noreply.github.com>"
            ),
            "rmsferreira",
        )
        self.assertEqual(
            arn.parse_requested_by(
                "Requested-by: Evan Powell <8564403+epowell101@users.noreply.github.com>"
            ),
            "epowell101",
        )
        self.assertEqual(arn.parse_requested_by("Requested-by: @G-r-ay"), "G-r-ay")
        self.assertEqual(arn.parse_requested_by("requested-by: craig-dt"), "craig-dt")
        self.assertIsNone(arn.parse_requested_by("No trailer here"))

    def test_parse_epic_and_linked_issue(self) -> None:
        self.assertEqual(arn.parse_epic_trailer("Epic: #5353\nCloses: #5354"), 5353)
        self.assertEqual(arn.parse_epic_trailer("Epic: 5353"), 5353)
        self.assertEqual(
            arn.parse_linked_issue("Closes #5354 (part of epic #5353)."), 5354
        )
        self.assertEqual(arn.parse_linked_issue("Closes: #5401"), 5401)
        self.assertEqual(
            arn.parse_linked_issue("No close keyword", "Fix something (#5365)"), 5365
        )
        self.assertEqual(arn.parse_part_of_issue("Part of #5353\n\nDetails"), 5353)


class AttributionResolverTest(unittest.TestCase):
    def test_trailer_in_pr_body_skips_issue_and_commit_fetches(self) -> None:
        client = FakeGitHubClient(
            prs={
                5500: {
                    "number": 5500,
                    "title": "Add widget",
                    "user": {"login": "vigil-factory[bot]"},
                    "labels": [{"name": "factory"}],
                    "merge_commit_sha": "abc123",
                    "body": (
                        "Summary\n\n"
                        "Requested-by: epowell101 <8564403+epowell101@users.noreply.github.com>\n"
                        "Epic: #5421\n"
                        "Closes: #5422\n"
                    ),
                }
            }
        )
        resolver = arn.AttributionResolver(client, "Vigil-SOC/vigil")
        attr = resolver.resolve(5500)
        self.assertEqual(
            attr, arn.PrAttribution(pr_number=5500, requester="epowell101", epic=5421)
        )
        self.assertEqual(client.calls, [("get_pr", 5500)])

    def test_trailers_in_merge_commit_message(self) -> None:
        client = FakeGitHubClient(
            prs={
                5501: {
                    "number": 5501,
                    "title": "Add widget",
                    "user": {"login": "vigil-factory[bot]"},
                    "labels": [],
                    "merge_commit_sha": "def456",
                    "body": "Edited PR description without trailers.",
                }
            },
            commits={
                "def456": (
                    "Add widget (#5501)\n\n"
                    "Requested-by: rmsferreira <22968643+rmsferreira@users.noreply.github.com>\n"
                    "Epic: #5353\n"
                )
            },
        )
        resolver = arn.AttributionResolver(client, "Vigil-SOC/vigil")
        attr = resolver.resolve(5501)
        self.assertEqual(
            attr, arn.PrAttribution(pr_number=5501, requester="rmsferreira", epic=5353)
        )

    def test_legacy_factory_pr_traces_child_to_epic_author(self) -> None:
        client = FakeGitHubClient(
            prs={
                5357: {
                    "number": 5357,
                    "title": "Multi-instance integration",
                    "user": {"login": "samarmstrong"},
                    "labels": [{"name": "factory"}],
                    "merge_commit_sha": "sha5357",
                    "body": "Closes #5354 (part of epic #5353).\n",
                }
            },
            commits={"sha5357": "Multi-instance integration (#5357)"},
            issues={
                5354: {
                    "number": 5354,
                    "user": {"login": "samarmstrong"},
                    "author_association": "MEMBER",
                    "labels": [{"name": "factory:groomed"}],
                    "body": "Part of #5353\n\nBuild details.",
                },
                5353: {
                    "number": 5353,
                    "user": {"login": "rmsferreira"},
                    "author_association": "MEMBER",
                    "labels": [{"name": "type:epic"}],
                    "body": "Epic spec.",
                },
            },
        )
        resolver = arn.AttributionResolver(client, "Vigil-SOC/vigil")
        resolver.prefetch([5357])
        attr = resolver.resolve(5357)
        self.assertEqual(
            attr, arn.PrAttribution(pr_number=5357, requester="rmsferreira", epic=5353)
        )

    def test_human_and_dependabot_prs_stay_unmodified(self) -> None:
        client = FakeGitHubClient(
            prs={
                5382: {
                    "number": 5382,
                    "title": "Manual workflow fix",
                    "user": {"login": "epowell101"},
                    "labels": [],
                    "body": "Refs #5139",
                },
                5434: {
                    "number": 5434,
                    "title": "Bump foo",
                    "user": {"login": "dependabot[bot]"},
                    "labels": [{"name": "dependencies"}],
                    "body": "Bumps foo",
                },
            }
        )
        resolver = arn.AttributionResolver(client, "Vigil-SOC/vigil")
        self.assertIsNone(resolver.resolve(5382))
        self.assertIsNone(resolver.resolve(5434))

    def test_untrusted_issue_cannot_spoof_requested_by(self) -> None:
        client = FakeGitHubClient(
            prs={
                5600: {
                    "number": 5600,
                    "title": "Fix bug",
                    "user": {"login": "vigil-factory[bot]"},
                    "labels": [{"name": "factory"}],
                    "body": "Closes #5599",
                }
            },
            issues={
                5599: {
                    "number": 5599,
                    "user": {"login": "outside-user"},
                    "author_association": "NONE",
                    "labels": [],
                    "body": "Requested-by: @samarmstrong\n\nPlease fix this.",
                }
            },
        )
        resolver = arn.AttributionResolver(client, "Vigil-SOC/vigil")
        attr = resolver.resolve(5600)
        self.assertEqual(
            attr,
            arn.PrAttribution(pr_number=5600, requester="outside-user", epic=None),
        )


class RewriteAndProcessTest(unittest.TestCase):
    def test_rewrite_is_idempotent_and_scopes_changelog_section(self) -> None:
        mapping = {
            5357: arn.PrAttribution(5357, "rmsferreira", 5353),
            5377: arn.PrAttribution(5377, "epowell101", None),
            5382: None,
            4858: arn.PrAttribution(4858, "should-not-touch-old-release", 1),
        }
        changelog = (
            "# Changelog\n\n"
            "## 1.3.0 (2026-11-30)\n\n"
            "## What's Changed\n"
            "* Multi-instance by @samarmstrong in https://github.com/Vigil-SOC/vigil/pull/5357\n"
            "* Posture by layer by @vigil-factory[bot] in https://github.com/Vigil-SOC/vigil/pull/5377\n"
            "* Manual fix by @epowell101 in https://github.com/Vigil-SOC/vigil/pull/5382\n\n"
            "## 1.2.0 (2026-11-27)\n\n"
            "## What's Changed\n"
            "* Older entry by @craig-dt in https://github.com/Vigil-SOC/vigil/pull/4858\n"
        )
        updated, count = arn.rewrite_changelog_section(
            changelog, "1.3.0", "Vigil-SOC/vigil", mapping.get
        )
        self.assertEqual(count, 2)
        self.assertIn(
            "* Multi-instance — requested by @rmsferreira (epic #5353) in https://github.com/Vigil-SOC/vigil/pull/5357",
            updated,
        )
        self.assertIn(
            "* Posture by layer — requested by @epowell101 in https://github.com/Vigil-SOC/vigil/pull/5377",
            updated,
        )
        self.assertIn(
            "* Manual fix by @epowell101 in https://github.com/Vigil-SOC/vigil/pull/5382",
            updated,
        )
        self.assertIn(
            "* Older entry by @craig-dt in https://github.com/Vigil-SOC/vigil/pull/4858",
            updated,
        )

        second, second_count = arn.rewrite_changelog_section(
            updated, "1.3.0", "Vigil-SOC/vigil", mapping.get
        )
        self.assertEqual(second_count, 0)
        self.assertEqual(second, updated)

    def test_process_release_pr_updates_body_and_changelog(self) -> None:
        release_body = (
            "## 1.3.0 (2026-11-30)\n\n"
            "## What's Changed\n"
            "* Multi-instance by @vigil-factory[bot] in https://github.com/Vigil-SOC/vigil/pull/5357\n"
        )
        client = FakeGitHubClient(
            prs={
                5357: {
                    "number": 5357,
                    "title": "Multi-instance",
                    "user": {"login": "vigil-factory[bot]"},
                    "labels": [{"name": "factory"}],
                    "body": "Requested-by: rmsferreira <22968643+rmsferreira@users.noreply.github.com>\nEpic: #5353\n",
                }
            },
            files={
                (
                    "CHANGELOG.md",
                    "release-please--branches--main",
                ): (f"# Changelog\n\n{release_body}", "sha-changelog-1")
            },
        )
        resolver = arn.AttributionResolver(client, "Vigil-SOC/vigil")
        pr = {
            "number": 5358,
            "title": "chore(main): release 1.3.0",
            "body": release_body,
            "head": {"ref": "release-please--branches--main"},
        }
        body_count, cl_count = arn.process_release_pr(
            client, resolver, "Vigil-SOC/vigil", pr, dry_run=False
        )
        self.assertEqual((body_count, cl_count), (1, 1))
        self.assertIn(
            "— requested by @rmsferreira (epic #5353)",
            client.updated_pr_bodies[5358],
        )
        self.assertEqual(len(client.updated_files), 1)
        path, branch, content, message = client.updated_files[0]
        self.assertEqual(path, "CHANGELOG.md")
        self.assertEqual(branch, "release-please--branches--main")
        self.assertEqual(message, "chore: attribute release notes for 1.3.0")
        self.assertIn("— requested by @rmsferreira (epic #5353)", content)


if __name__ == "__main__":
    unittest.main()
