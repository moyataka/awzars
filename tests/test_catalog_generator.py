import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("catalog", ROOT / "scripts/update_aws_read_catalog.py")
catalog = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(catalog)


class CatalogTests(unittest.TestCase):
    def test_missing_and_mutating_classification_fails_closed(self):
        self.assertIsNotNone(catalog.exclusion("service:GetData", {}))
        safe = {"Annotations": {"Properties": {name: False for name in catalog.PROPERTIES}}}
        self.assertIsNone(catalog.exclusion("service:GetData", safe))
        for field in catalog.PROPERTIES:
            changed = {"Annotations": {"Properties": dict(safe["Annotations"]["Properties"], **{field: True})}}
            self.assertIsNotNone(catalog.exclusion("service:GetData", changed))

    def test_read_labels_do_not_approve_credentials_or_execution(self):
        for operation, actions in [
            ("apigateway/GetApiKey", ["apigateway:GET"]),
            ("s3control/GetDataAccess", ["s3:GetDataAccess"]),
            ("bedrock-agent-runtime/InvokeAgent", ["bedrock:InvokeAgent"]),
            ("acm/ExportCertificate", ["acm:ExportCertificate"]),
            ("cloudformation/DetectStackDrift", ["cloudformation:DetectStackDrift"]),
            ("logs/StartQuery", ["logs:StartQuery"]),
        ]:
            self.assertIsNotNone(catalog.operation_exclusion(operation, actions), operation)
        self.assertIsNone(catalog.operation_exclusion("dynamodb/Query", ["dynamodb:Query"]))
        self.assertIsNone(catalog.operation_exclusion("personalize-runtime/GetRecommendations", ["personalize:GetRecommendations"]))

    def test_known_secret_bearing_reads_and_unmask_are_excluded(self):
        for operation, actions in [
            ("gamelift/GetComputeAccess", ["gamelift:GetComputeAccess"]),
            ("ssm/GetParameterHistory", ["ssm:GetParameterHistory"]),
            ("lambda/GetFunction", ["lambda:GetFunction"]),
            ("keyspaces/ListTables", ["cassandra:Select"]),
            ("auditmanager/GetEvidenceFileUploadUrl", ["auditmanager:GetEvidenceFileUploadUrl"]),
        ]:
            self.assertIsNotNone(catalog.operation_exclusion(operation, actions), operation)
        pinned = {
            "excluded": {},
            "operations": {
                "logs/GetLogEvents": {"service": "logs", "operation": "GetLogEvents", "command": "get-log-events",
                                      "actions": ["logs:GetLogEvents", "logs:Unmask"], "global": False},
                "lambda/GetFunction": {"service": "lambda", "operation": "GetFunction", "command": "get-function",
                                       "actions": ["lambda:GetFunction"], "global": False},
            },
        }
        refiltered = catalog.refilter(pinned)
        self.assertEqual(refiltered["operations"]["logs/GetLogEvents"]["actions"], ["logs:GetLogEvents"])
        self.assertIn("lambda/GetFunction", refiltered["excluded"])
        self.assertEqual(refiltered["services"], ["logs"])

    def test_encoding_is_valid_json_with_one_entry_per_line(self):
        import json
        pinned = catalog.refilter({
            "version": 1, "excluded": {"a/B": "x"},
            "operations": {
                "s3/ListBuckets": {"service": "s3", "operation": "ListBuckets", "command": "list-buckets",
                                   "actions": ["s3:ListAllMyBuckets"], "global": True},
                "s3/GetObject": {"service": "s3", "operation": "GetObject", "command": "get-object",
                                 "actions": ["s3:GetObject"], "global": False},
            },
        })
        encoded = catalog.encode(pinned)
        self.assertEqual(catalog.load(encoded), pinned)
        self.assertIn('{"operation":"a/B","reason":"x"}', encoded)
        self.assertEqual(sum('"s3/' in line for line in encoded.splitlines()), 2)
        self.assertEqual(catalog.encode(catalog.refilter(catalog.load(encoded))), encoded)

    def test_the_committed_catalog_matches_the_rules(self):
        path = ROOT / "src/auth/aws/read_only/catalog.json"
        current = path.read_text()
        self.assertEqual(catalog.encode(catalog.refilter(catalog.load(current))), current)
        self.assertNotIn("source_sha256", current)


if __name__ == "__main__":
    unittest.main()
