import io
import json
import unittest
import urllib.error

from src.cli.github_pr import (
    DEFAULT_STICKY_MARKER,
    GitHubPRError,
    extract_inline_comments,
    post_pr_review,
    upsert_sticky_comment,
)


class _FakeResp:
    def __init__(self, status: int, body: object):
        self.status = status
        self._data = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestGitHubPRPoster(unittest.TestCase):
    def test_upsert_sticky_comment_updates_existing_marker(self):
        calls = []

        def fake_open(req, timeout=30):
            calls.append((req.get_method(), req.full_url, json.loads(req.data.decode("utf-8")) if req.data else None))
            if req.get_method() == "GET":
                return _FakeResp(200, [{"id": 77, "body": f"{DEFAULT_STICKY_MARKER}\nold body"}])
            return _FakeResp(200, {"id": 77})

        out = upsert_sticky_comment("owner/repo", 12, "tok_abc", "## ZeroNit Review — Clean", opener=fake_open)
        self.assertEqual(out, {"action": "updated", "comment_id": 77})
        self.assertEqual(calls[1][0], "PATCH")
        self.assertTrue(calls[1][1].endswith("/repos/owner/repo/issues/comments/77"))
        self.assertIn(DEFAULT_STICKY_MARKER, calls[1][2]["body"])

    def test_post_pr_review_creates_sticky_and_inline_suggestion_and_handles_422(self):
        rev = {
            "deep_review": True,
            "secret_findings": [{"ruleId": "SEC-SECRET-AWS", "file": "cfg.ts", "line": 3, "description": "AWS key", "masked_preview": "AKIA...R2"}],
            "semantic_reviews": [{
                "semantic": {
                    "verified_outage": True,
                    "verdict": "CONFIRMED_BUG",
                    "founder_view": {"one_sentence_risk": "SQL risk"},
                    "findings": [{
                        "file": "src/db.ts",
                        "line": 14,
                        "description": "raw sql",
                        "suggested_patch": {
                            "verified_patch": True,
                            "start_line": 13,
                            "end_line": 14,
                            "replacement_code": "return sql.val(path);",
                        },
                    }],
                }
            }],
        }
        comments = extract_inline_comments(rev)
        self.assertEqual(len(comments), 2)
        self.assertEqual(comments[1]["start_line"], 13)
        self.assertIn("```suggestion", comments[1]["body"])

        methods = []

        def fake_open_ok(req, timeout=30):
            methods.append((req.get_method(), req.full_url))
            if req.get_method() == "GET":
                return _FakeResp(200, [])
            if req.full_url.endswith("/issues/5/comments"):
                return _FakeResp(201, {"id": 901})
            return _FakeResp(200, {"id": 555})

        res = post_pr_review(rev, "owner/repo", 5, "tok", head_sha="deadbeef", opener=fake_open_ok)
        self.assertEqual(res["sticky_comment"], {"action": "created", "comment_id": 901})
        self.assertEqual(res["inline_review"]["status"], "posted")
        self.assertEqual(res["inline_review"]["posted"], 2)

        def fake_open_422(req, timeout=30):
            if req.get_method() == "GET":
                return _FakeResp(200, [])
            if req.full_url.endswith("/issues/5/comments"):
                return _FakeResp(201, {"id": 902})
            raise urllib.error.HTTPError(req.full_url, 422, "Unprocessable Entity", {}, io.BytesIO(b'{"message":"line invalid"}'))

        res422 = post_pr_review(rev, "owner/repo", 5, "tok", head_sha="deadbeef", opener=fake_open_422)
        self.assertEqual(res422["sticky_comment"], {"action": "created", "comment_id": 902})
        self.assertEqual(res422["inline_review"]["status"], "skipped_422_outside_diff")

    def test_rejects_invalid_repo_and_missing_token(self):
        with self.assertRaises(GitHubPRError):
            upsert_sticky_comment("../evil", 1, "tok", "body")
        with self.assertRaises(GitHubPRError):
            upsert_sticky_comment("owner/repo", 1, "", "body")


if __name__ == "__main__":
    unittest.main()
