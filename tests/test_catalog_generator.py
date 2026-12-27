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

    def test_operations_sharing_the_action_of_a_secret_read_are_excluded(self):
        recommendations = ["compute-optimizer:GetLambdaFunctionRecommendations", "lambda:ListFunctions"]
        self.assertIsNotNone(catalog.operation_exclusion(
            "compute-optimizer/GetLambdaFunctionRecommendations", recommendations))
        for action in sorted(set(catalog.EXCLUDED_OPERATIONS.values())):
            self.assertIsNotNone(catalog.operation_exclusion("other/GetData", [action]), action)
        # Only the action that grants the secret read counts, not its companions.
        self.assertIsNone(catalog.operation_exclusion("lambda/ListTags", ["lambda:ListTags"]))

    def test_environment_user_data_and_bootstrap_argument_reads_are_excluded(self):
        for operation, action in [
            ("codebuild/BatchGetBuildBatches", "codebuild:BatchGetBuildBatches"),
            ("sagemaker/DescribeTrainingJob", "sagemaker:DescribeTrainingJob"),
            ("sagemaker/DescribeProcessingJob", "sagemaker:DescribeProcessingJob"),
            ("sagemaker/DescribeTransformJob", "sagemaker:DescribeTransformJob"),
            ("ec2/DescribeSpotFleetRequests", "ec2:DescribeSpotFleetRequests"),
            ("ec2/DescribeSpotInstanceRequests", "ec2:DescribeSpotInstanceRequests"),
            ("emr/ListBootstrapActions", "elasticmapreduce:ListBootstrapActions"),
        ]:
            self.assertEqual(catalog.EXCLUDED_OPERATIONS.get(operation), action, operation)
            self.assertIsNotNone(catalog.operation_exclusion(operation, [action]), operation)

    def test_the_rust_secret_read_actions_match_the_generator(self):
        import re
        source = (ROOT / "src/auth/aws/read_only/catalog.rs").read_text()
        block = re.search(r"const SECRET_READ_ACTIONS: &\[&str\] = &\[(.*?)\];", source, re.DOTALL)
        self.assertIsNotNone(block, "SECRET_READ_ACTIONS not found in catalog.rs")
        actions = re.findall(r'"([^"]+)"', block.group(1))
        self.assertEqual(len(actions), len(set(actions)), "duplicate entries in SECRET_READ_ACTIONS")
        self.assertEqual(set(actions), set(catalog.EXCLUDED_OPERATIONS.values()))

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
        encoded, excluded = catalog.encode(pinned)
        self.assertEqual(catalog.load(encoded, excluded), pinned)
        self.assertIn('{"operation":"a/B","reason":"x"}', excluded)
        self.assertNotIn("a/B", encoded)
        self.assertNotIn("excluded", json.loads(encoded))
        self.assertEqual(sum('"s3/' in line for line in encoded.splitlines()), 2)
        self.assertEqual(catalog.encode(catalog.refilter(catalog.load(encoded, excluded))), (encoded, excluded))

    def test_a_single_file_catalog_splits_without_changing_operations(self):
        import json
        operations = {
            "s3/ListBuckets": {"service": "s3", "operation": "ListBuckets", "command": "list-buckets",
                               "actions": ["s3:ListAllMyBuckets"], "global": True},
            "lambda/GetFunction": {"service": "lambda", "operation": "GetFunction", "command": "get-function",
                                   "actions": ["lambda:GetFunction"], "global": False},
        }
        legacy = catalog.encode_document(
            {"version": 1, "excluded": {"a/B": "x"}, "operations": operations, "services": []})
        encoded, excluded = catalog.encode(catalog.refilter(catalog.load(legacy)))
        self.assertEqual(sorted(json.loads(encoded)["operations"]), ["s3/ListBuckets"])
        self.assertEqual(json.loads(excluded), {"excluded": [
            {"operation": "a/B", "reason": "x"},
            {"operation": "lambda/GetFunction", "reason": "credentials_secrets_or_stateful_read"},
        ]})
        with self.assertRaises(ValueError):
            catalog.load(legacy, excluded)

    def test_check_and_refilter_cover_both_files(self):
        import subprocess
        import sys
        import tempfile
        script = ROOT / "scripts/update_aws_read_catalog.py"
        legacy = catalog.encode_document({"version": 1, "excluded": {"a/B": "x"}, "operations": {
            "s3/ListBuckets": {"service": "s3", "operation": "ListBuckets", "command": "list-buckets",
                               "actions": ["s3:ListAllMyBuckets"], "global": True}}, "services": []})

        def run(*args):
            return subprocess.run([sys.executable, "-I", str(script), *args],
                                  capture_output=True, text=True, check=False).returncode

        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "catalog.json"
            excluded = pathlib.Path(directory) / "catalog-excluded.json"
            self.assertEqual(catalog.excluded_path(path), excluded)
            path.write_text(legacy)
            self.assertNotEqual(run("--check", str(path)), 0)
            self.assertEqual(run("--refilter", str(path)), 0)
            self.assertTrue(excluded.exists())
            self.assertEqual(run("--check", str(path)), 0)
            excluded.write_text(excluded.read_text().rstrip("\n"))
            self.assertNotEqual(run("--check", str(path)), 0)
            excluded.unlink()
            self.assertNotEqual(run("--check", str(path)), 0)

    def test_the_committed_catalog_matches_the_rules(self):
        import json
        path = ROOT / "src/auth/aws/read_only/catalog.json"
        current = path.read_text()
        excluded = catalog.excluded_path(path).read_text()
        self.assertEqual(catalog.encode(catalog.refilter(catalog.load(current, excluded))), (current, excluded))
        self.assertNotIn("source_sha256", current)
        # Only what the runtime reads is compiled in.
        self.assertEqual(sorted(json.loads(current)),
                         ["operations", "reference_services", "retrieved_at", "services", "source", "version"])


if __name__ == "__main__":
    unittest.main()
