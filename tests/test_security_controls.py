"""
DevSecOps POC — Automated Security Configuration Tests
=======================================================
Validates that all security controls are correctly configured across:
  - Docker (multi-stage build, non-root user, minimal base)
  - Kubernetes (deployment security context, network policy, RBAC)
  - Terraform (ECR scan-on-push, KMS encryption, IRSA)
  - GitHub Actions CI/CD (Trivy scan, OIDC, no long-lived keys)

Run with: pytest tests/test_security_controls.py -v
"""

import re
import json
from pathlib import Path

import pytest
import yaml

# ---------------------------------------------------------------------------
# Path fixtures — resolve all file paths relative to the repo root
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).parent.parent


@pytest.fixture(scope="session")
def dockerfile_content():
    path = REPO_ROOT / "docker" / "Dockerfile"
    assert path.exists(), f"Dockerfile not found at {path}"
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="session")
def deployment_manifest():
    path = REPO_ROOT / "kubernetes" / "deployment.yaml"
    assert path.exists(), f"deployment.yaml not found at {path}"
    docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    # Return the Deployment document specifically
    for doc in docs:
        if doc and doc.get("kind") == "Deployment":
            return doc
    pytest.fail("No Deployment document found in deployment.yaml")


@pytest.fixture(scope="session")
def network_policy_docs():
    path = REPO_ROOT / "kubernetes" / "network-policy.yaml"
    assert path.exists(), f"network-policy.yaml not found at {path}"
    return list(yaml.safe_load_all(path.read_text(encoding="utf-8")))


@pytest.fixture(scope="session")
def rbac_docs():
    path = REPO_ROOT / "kubernetes" / "rbac.yaml"
    assert path.exists(), f"rbac.yaml not found at {path}"
    return list(yaml.safe_load_all(path.read_text(encoding="utf-8")))


@pytest.fixture(scope="session")
def terraform_content():
    path = REPO_ROOT / "terraform" / "main.tf"
    assert path.exists(), f"main.tf not found at {path}"
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="session")
def ci_workflow_content():
    path = REPO_ROOT / ".github" / "workflows" / "devsecops-pipeline.yml"
    assert path.exists(), f"CI workflow not found at {path}"
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="session")
def ci_workflow_yaml():
    path = REPO_ROOT / ".github" / "workflows" / "devsecops-pipeline.yml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


# ===========================================================================
# SECTION 1: Dockerfile Tests
# ===========================================================================

class TestDockerfile:
    """Validate the Dockerfile implements container hardening best practices."""

    def test_uses_multistage_build(self, dockerfile_content):
        """Dockerfile must define at least two FROM stages."""
        from_count = len(re.findall(r"^\s*FROM\s+", dockerfile_content, re.MULTILINE))
        assert from_count >= 2, (
            f"Expected at least 2 FROM stages (multi-stage build), found {from_count}"
        )

    def test_has_builder_stage(self, dockerfile_content):
        """First FROM stage must be named 'builder'."""
        assert re.search(r"FROM\s+\S+\s+AS\s+builder", dockerfile_content, re.IGNORECASE), (
            "Dockerfile must have a 'builder' stage: FROM <image> AS builder"
        )

    def test_has_production_stage(self, dockerfile_content):
        """Second FROM stage must be named 'production'."""
        assert re.search(r"FROM\s+\S+\s+AS\s+production", dockerfile_content, re.IGNORECASE), (
            "Dockerfile must have a 'production' stage: FROM <image> AS production"
        )

    def test_non_root_user_created(self, dockerfile_content):
        """Dockerfile must create a non-root user via 'useradd' or 'adduser'."""
        assert re.search(r"(useradd|adduser)\s+", dockerfile_content), (
            "Dockerfile must create a non-root user with useradd or adduser"
        )

    def test_user_directive_set(self, dockerfile_content):
        """Dockerfile must set USER directive to switch to non-root user."""
        assert re.search(r"^\s*USER\s+\w+", dockerfile_content, re.MULTILINE), (
            "Dockerfile must include USER directive to run as non-root"
        )

    def test_user_is_not_root(self, dockerfile_content):
        """USER directive must not be set to 'root' or '0'."""
        user_lines = re.findall(r"^\s*USER\s+(\S+)", dockerfile_content, re.MULTILINE)
        for user in user_lines:
            assert user.lower() not in ("root", "0"), (
                f"USER directive must not set root user, found: USER {user}"
            )

    def test_base_image_is_slim_or_distroless(self, dockerfile_content):
        """Base image should use a minimal variant (slim, alpine, or distroless)."""
        from_lines = re.findall(r"^FROM\s+(\S+)", dockerfile_content, re.IGNORECASE | re.MULTILINE)
        for image in from_lines:
            assert any(keyword in image.lower() for keyword in ("slim", "alpine", "distroless")), (
                f"Base image '{image}' should use a minimal variant (slim/alpine/distroless)"
            )

    def test_base_image_pinned_with_digest(self, dockerfile_content):
        """At least one FROM statement should pin the image by SHA256 digest."""
        assert re.search(r"FROM\s+\S+@sha256:[a-f0-9]{64}", dockerfile_content, re.IGNORECASE), (
            "At least one base image must be pinned with a SHA256 digest to prevent supply-chain drift"
        )

    def test_no_sudo_installed(self, dockerfile_content):
        """Dockerfile must not install sudo (would allow privilege escalation)."""
        assert "sudo" not in dockerfile_content.lower(), (
            "Dockerfile must not install sudo — this creates a privilege escalation vector"
        )

    def test_healthcheck_defined(self, dockerfile_content):
        """Dockerfile must define a HEALTHCHECK instruction."""
        assert re.search(r"^\s*HEALTHCHECK\s+", dockerfile_content, re.MULTILINE), (
            "Dockerfile must define a HEALTHCHECK instruction for container orchestration"
        )

    def test_copies_from_builder_stage(self, dockerfile_content):
        """Production stage must COPY from the builder stage."""
        assert re.search(r"COPY\s+--from=builder", dockerfile_content, re.IGNORECASE), (
            "Production stage must use 'COPY --from=builder' to pull only compiled artifacts"
        )

    def test_no_apt_cache_left(self, dockerfile_content):
        """apt-get install commands must clean up package lists."""
        if "apt-get install" in dockerfile_content:
            assert "rm -rf /var/lib/apt/lists/*" in dockerfile_content, (
                "apt-get install must be followed by 'rm -rf /var/lib/apt/lists/*' to reduce image size"
            )

    def test_has_oci_labels(self, dockerfile_content):
        """Dockerfile must include OCI standard image labels."""
        assert "org.opencontainers.image" in dockerfile_content, (
            "Dockerfile must include OCI standard labels (org.opencontainers.image.*)"
        )


# ===========================================================================
# SECTION 2: Kubernetes Deployment Tests
# ===========================================================================

class TestKubernetesDeployment:
    """Validate the Kubernetes Deployment manifest implements Pod security hardening."""

    def _get_security_context(self, deployment_manifest):
        """Extract the container-level securityContext from the deployment."""
        containers = deployment_manifest["spec"]["template"]["spec"]["containers"]
        assert len(containers) > 0, "Deployment must have at least one container"
        sc = containers[0].get("securityContext", {})
        assert sc, "Container must have a securityContext defined"
        return sc

    def _get_pod_security_context(self, deployment_manifest):
        """Extract the pod-level securityContext."""
        return deployment_manifest["spec"]["template"]["spec"].get("securityContext", {})

    def test_run_as_non_root_true(self, deployment_manifest):
        """Container securityContext must set runAsNonRoot: true."""
        sc = self._get_security_context(deployment_manifest)
        assert sc.get("runAsNonRoot") is True, (
            "Container securityContext.runAsNonRoot must be true"
        )

    def test_read_only_root_filesystem_true(self, deployment_manifest):
        """Container securityContext must set readOnlyRootFilesystem: true."""
        sc = self._get_security_context(deployment_manifest)
        assert sc.get("readOnlyRootFilesystem") is True, (
            "Container securityContext.readOnlyRootFilesystem must be true"
        )

    def test_allow_privilege_escalation_false(self, deployment_manifest):
        """Container securityContext must set allowPrivilegeEscalation: false."""
        sc = self._get_security_context(deployment_manifest)
        assert sc.get("allowPrivilegeEscalation") is False, (
            "Container securityContext.allowPrivilegeEscalation must be false"
        )

    def test_privileged_false(self, deployment_manifest):
        """Container must not run in privileged mode."""
        sc = self._get_security_context(deployment_manifest)
        assert sc.get("privileged", False) is False, (
            "Container securityContext.privileged must be false or absent"
        )

    def test_capabilities_all_dropped(self, deployment_manifest):
        """Container must drop ALL Linux capabilities."""
        sc = self._get_security_context(deployment_manifest)
        capabilities = sc.get("capabilities", {})
        drop_list = capabilities.get("drop", [])
        assert "ALL" in drop_list, (
            "Container securityContext.capabilities.drop must include 'ALL'"
        )

    def test_run_as_user_nonzero(self, deployment_manifest):
        """Container runAsUser must be a non-zero UID."""
        sc = self._get_security_context(deployment_manifest)
        run_as_user = sc.get("runAsUser", 0)
        assert run_as_user != 0, (
            f"Container securityContext.runAsUser must not be 0 (root), found: {run_as_user}"
        )

    def test_pod_security_context_run_as_non_root(self, deployment_manifest):
        """Pod-level securityContext must also set runAsNonRoot: true."""
        psc = self._get_pod_security_context(deployment_manifest)
        assert psc.get("runAsNonRoot") is True, (
            "Pod-level securityContext.runAsNonRoot must be true"
        )

    def test_seccomp_profile_set(self, deployment_manifest):
        """Pod must define a seccompProfile."""
        psc = self._get_pod_security_context(deployment_manifest)
        seccomp = psc.get("seccompProfile", {})
        assert seccomp.get("type") in ("RuntimeDefault", "Localhost"), (
            "Pod securityContext.seccompProfile.type must be RuntimeDefault or Localhost"
        )

    def test_resource_limits_defined(self, deployment_manifest):
        """Container must define resource limits (CPU and memory)."""
        containers = deployment_manifest["spec"]["template"]["spec"]["containers"]
        resources = containers[0].get("resources", {})
        limits = resources.get("limits", {})
        assert "cpu" in limits and "memory" in limits, (
            "Container must define both CPU and memory resource limits"
        )

    def test_resource_requests_defined(self, deployment_manifest):
        """Container must define resource requests (CPU and memory)."""
        containers = deployment_manifest["spec"]["template"]["spec"]["containers"]
        resources = containers[0].get("resources", {})
        requests = resources.get("requests", {})
        assert "cpu" in requests and "memory" in requests, (
            "Container must define both CPU and memory resource requests"
        )

    def test_liveness_probe_defined(self, deployment_manifest):
        """Container must define a liveness probe."""
        containers = deployment_manifest["spec"]["template"]["spec"]["containers"]
        assert containers[0].get("livenessProbe"), (
            "Container must define a livenessProbe"
        )

    def test_readiness_probe_defined(self, deployment_manifest):
        """Container must define a readiness probe."""
        containers = deployment_manifest["spec"]["template"]["spec"]["containers"]
        assert containers[0].get("readinessProbe"), (
            "Container must define a readinessProbe"
        )

    def test_service_account_name_not_default(self, deployment_manifest):
        """Deployment must use a dedicated service account, not 'default'."""
        sa = deployment_manifest["spec"]["template"]["spec"].get("serviceAccountName", "default")
        assert sa != "default", (
            f"Deployment must use a named service account (not 'default'), found: {sa}"
        )

    def test_irsa_annotation_on_service_account(self, deployment_manifest):
        """ServiceAccount name should suggest IRSA is configured (non-default SA)."""
        sa = deployment_manifest["spec"]["template"]["spec"].get("serviceAccountName", "")
        assert sa and sa != "default", (
            "Deployment must reference a service account configured with IRSA annotations"
        )


# ===========================================================================
# SECTION 3: NetworkPolicy Tests
# ===========================================================================

class TestNetworkPolicy:
    """Validate the NetworkPolicy implements default-deny with explicit allow rules."""

    def test_default_deny_policy_exists(self, network_policy_docs):
        """A default deny-all NetworkPolicy must exist."""
        deny_all = [
            doc for doc in network_policy_docs
            if doc and doc.get("kind") == "NetworkPolicy"
            and doc.get("metadata", {}).get("name") == "default-deny-all"
        ]
        assert len(deny_all) == 1, (
            "A NetworkPolicy named 'default-deny-all' must exist"
        )

    def test_default_deny_covers_all_pods(self, network_policy_docs):
        """Default deny policy must apply to all pods (empty podSelector)."""
        deny_all = next(
            (doc for doc in network_policy_docs
             if doc and doc.get("metadata", {}).get("name") == "default-deny-all"),
            None
        )
        assert deny_all is not None, "default-deny-all NetworkPolicy not found"
        pod_selector = deny_all["spec"].get("podSelector", {})
        assert pod_selector == {} or pod_selector is None or pod_selector == {"matchLabels": {}}, (
            "default-deny-all podSelector must be empty (applies to all pods)"
        )

    def test_default_deny_blocks_ingress_and_egress(self, network_policy_docs):
        """Default deny policy must block both ingress and egress."""
        deny_all = next(
            (doc for doc in network_policy_docs
             if doc and doc.get("metadata", {}).get("name") == "default-deny-all"),
            None
        )
        policy_types = deny_all["spec"].get("policyTypes", [])
        assert "Ingress" in policy_types and "Egress" in policy_types, (
            "default-deny-all must specify both Ingress and Egress in policyTypes"
        )

    def test_dns_egress_policy_exists(self, network_policy_docs):
        """A NetworkPolicy allowing DNS egress (port 53) must exist."""
        dns_policies = [
            doc for doc in network_policy_docs
            if doc and doc.get("kind") == "NetworkPolicy"
            and doc.get("metadata", {}).get("name") == "allow-egress-dns"
        ]
        assert len(dns_policies) == 1, (
            "A NetworkPolicy named 'allow-egress-dns' must exist to permit DNS resolution"
        )

    def test_dns_egress_allows_port_53(self, network_policy_docs):
        """DNS egress policy must permit port 53."""
        dns_policy = next(
            (doc for doc in network_policy_docs
             if doc and doc.get("metadata", {}).get("name") == "allow-egress-dns"),
            None
        )
        assert dns_policy is not None, "allow-egress-dns NetworkPolicy not found"
        egress_rules = dns_policy["spec"].get("egress", [])
        ports_allowed = [
            p["port"]
            for rule in egress_rules
            for p in rule.get("ports", [])
        ]
        assert 53 in ports_allowed, (
            "allow-egress-dns must explicitly allow port 53 for DNS resolution"
        )

    def test_ingress_from_nginx_policy_exists(self, network_policy_docs):
        """A NetworkPolicy allowing ingress from nginx must exist."""
        nginx_policies = [
            doc for doc in network_policy_docs
            if doc and doc.get("kind") == "NetworkPolicy"
            and "nginx" in doc.get("metadata", {}).get("name", "").lower()
        ]
        assert len(nginx_policies) >= 1, (
            "At least one NetworkPolicy allowing ingress from the nginx ingress controller must exist"
        )

    def test_multiple_network_policies_defined(self, network_policy_docs):
        """There must be at least 3 NetworkPolicy documents (deny-all + allow rules)."""
        np_count = sum(
            1 for doc in network_policy_docs
            if doc and doc.get("kind") == "NetworkPolicy"
        )
        assert np_count >= 3, (
            f"At least 3 NetworkPolicy documents expected (deny-all + explicit allow rules), found {np_count}"
        )


# ===========================================================================
# SECTION 4: RBAC Tests
# ===========================================================================

class TestRBAC:
    """Validate that RBAC is configured with least-privilege principles."""

    def test_service_account_exists(self, rbac_docs):
        """A ServiceAccount must be defined."""
        sa_docs = [doc for doc in rbac_docs if doc and doc.get("kind") == "ServiceAccount"]
        assert len(sa_docs) >= 1, "At least one ServiceAccount must be defined in rbac.yaml"

    def test_service_account_has_irsa_annotation(self, rbac_docs):
        """ServiceAccount must have the IRSA annotation."""
        sa = next(
            (doc for doc in rbac_docs
             if doc and doc.get("kind") == "ServiceAccount"
             and doc.get("metadata", {}).get("name") == "devsecops-app-sa"),
            None
        )
        assert sa is not None, "ServiceAccount 'devsecops-app-sa' not found in rbac.yaml"
        annotations = sa.get("metadata", {}).get("annotations", {})
        assert "eks.amazonaws.com/role-arn" in annotations, (
            "ServiceAccount must have 'eks.amazonaws.com/role-arn' annotation for IRSA"
        )

    def test_role_exists(self, rbac_docs):
        """At least one Role must be defined (namespace-scoped, not ClusterRole)."""
        roles = [doc for doc in rbac_docs if doc and doc.get("kind") == "Role"]
        assert len(roles) >= 1, "At least one Role (not ClusterRole) must be defined"

    def test_no_cluster_role_used(self, rbac_docs):
        """No ClusterRole should be defined — namespace-scoped only."""
        cluster_roles = [doc for doc in rbac_docs if doc and doc.get("kind") == "ClusterRole"]
        assert len(cluster_roles) == 0, (
            "No ClusterRole should be defined — use namespace-scoped Role for least privilege"
        )

    def test_role_has_no_wildcard_verbs(self, rbac_docs):
        """Role rules must not use wildcard (*) verbs."""
        roles = [doc for doc in rbac_docs if doc and doc.get("kind") == "Role"]
        for role in roles:
            for rule in role.get("rules", []):
                assert "*" not in rule.get("verbs", []), (
                    f"Role '{role['metadata']['name']}' uses wildcard verb '*' — specify exact verbs"
                )

    def test_role_has_no_wildcard_resources(self, rbac_docs):
        """Role rules must not use wildcard (*) resource names."""
        roles = [doc for doc in rbac_docs if doc and doc.get("kind") == "Role"]
        for role in roles:
            for rule in role.get("rules", []):
                assert "*" not in rule.get("resources", []), (
                    f"Role '{role['metadata']['name']}' uses wildcard resource '*' — specify exact resources"
                )

    def test_role_binding_exists(self, rbac_docs):
        """A RoleBinding must exist to attach the Role to the ServiceAccount."""
        bindings = [doc for doc in rbac_docs if doc and doc.get("kind") == "RoleBinding"]
        assert len(bindings) >= 1, "At least one RoleBinding must be defined"

    def test_role_binding_references_correct_sa(self, rbac_docs):
        """The primary RoleBinding must reference the application's ServiceAccount."""
        binding = next(
            (doc for doc in rbac_docs
             if doc and doc.get("kind") == "RoleBinding"
             and doc.get("metadata", {}).get("name") == "devsecops-app-rolebinding"),
            None
        )
        assert binding is not None, "RoleBinding 'devsecops-app-rolebinding' not found"
        subjects = binding.get("subjects", [])
        sa_subjects = [s for s in subjects if s.get("kind") == "ServiceAccount"]
        assert any(s["name"] == "devsecops-app-sa" for s in sa_subjects), (
            "RoleBinding must bind to 'devsecops-app-sa' ServiceAccount"
        )


# ===========================================================================
# SECTION 5: Terraform Tests
# ===========================================================================

class TestTerraform:
    """Validate the Terraform configuration implements AWS security best practices."""

    def test_ecr_scan_on_push_enabled(self, terraform_content):
        """ECR repository must have scan_on_push = true."""
        assert re.search(r"scan_on_push\s*=\s*true", terraform_content), (
            "ECR image_scanning_configuration must set scan_on_push = true"
        )

    def test_ecr_image_tag_immutable(self, terraform_content):
        """ECR repository must set image_tag_mutability to IMMUTABLE."""
        assert re.search(r'image_tag_mutability\s*=\s*"IMMUTABLE"', terraform_content), (
            "ECR repository must set image_tag_mutability = \"IMMUTABLE\""
        )

    def test_ecr_kms_encryption_configured(self, terraform_content):
        """ECR repository must use KMS encryption."""
        assert re.search(r'encryption_type\s*=\s*"KMS"', terraform_content), (
            "ECR encryption_configuration must set encryption_type = \"KMS\""
        )

    def test_kms_key_rotation_enabled(self, terraform_content):
        """KMS key must have automatic key rotation enabled."""
        assert re.search(r"enable_key_rotation\s*=\s*true", terraform_content), (
            "KMS key must have enable_key_rotation = true for compliance"
        )

    def test_irsa_role_defined(self, terraform_content):
        """Terraform must define an IAM role for IRSA."""
        assert "aws_iam_role" in terraform_content, (
            "Terraform must define an aws_iam_role resource for IRSA"
        )

    def test_irsa_uses_oidc_trust(self, terraform_content):
        """IRSA trust policy must use AssumeRoleWithWebIdentity (OIDC)."""
        assert "AssumeRoleWithWebIdentity" in terraform_content, (
            "IRSA IAM role trust policy must use AssumeRoleWithWebIdentity for OIDC federation"
        )

    def test_oidc_provider_defined(self, terraform_content):
        """Terraform must define an OIDC identity provider."""
        assert "aws_iam_openid_connect_provider" in terraform_content, (
            "Terraform must define aws_iam_openid_connect_provider for IRSA"
        )

    def test_imdsv2_required(self, terraform_content):
        """EKS node group must require IMDSv2 (http_tokens = required)."""
        assert re.search(r'http_tokens\s*=\s*"required"', terraform_content), (
            "EKS node group must set http_tokens = \"required\" to enforce IMDSv2"
        )

    def test_s3_backend_encryption(self, terraform_content):
        """Terraform S3 backend must have encrypt = true."""
        assert re.search(r"encrypt\s*=\s*true", terraform_content), (
            "Terraform S3 backend must have encrypt = true for state file encryption"
        )

    def test_no_hardcoded_aws_credentials(self, terraform_content):
        """Terraform must not contain hardcoded AWS access keys."""
        assert not re.search(r"AKIA[0-9A-Z]{16}", terraform_content), (
            "Terraform must not contain hardcoded AWS access key IDs (AKIA...)"
        )


# ===========================================================================
# SECTION 6: CI/CD Pipeline Tests
# ===========================================================================

class TestCIPipeline:
    """Validate the GitHub Actions pipeline enforces security scanning and OIDC auth."""

    def test_trivy_scan_job_exists(self, ci_workflow_content):
        """CI pipeline must include a Trivy scan step."""
        assert "trivy-action" in ci_workflow_content or "aquasecurity/trivy" in ci_workflow_content, (
            "CI pipeline must include a Trivy vulnerability scan step"
        )

    def test_trivy_fails_on_critical(self, ci_workflow_content):
        """Trivy scan must be configured to fail the pipeline on CRITICAL severity."""
        assert re.search(r'exit-code["\s:]+["\']?1', ci_workflow_content), (
            "Trivy scan must set exit-code: '1' to fail the pipeline on CRITICAL findings"
        )

    def test_snyk_scan_job_exists(self, ci_workflow_content):
        """CI pipeline must include a Snyk scan step."""
        assert "snyk" in ci_workflow_content.lower(), (
            "CI pipeline must include a Snyk vulnerability scan step"
        )

    def test_oidc_permission_configured(self, ci_workflow_yaml):
        """CI pipeline must grant id-token: write permission for OIDC."""
        permissions = ci_workflow_yaml.get("permissions", {})
        assert permissions.get("id-token") == "write", (
            "GitHub Actions workflow must set permissions.id-token: write for OIDC AWS auth"
        )

    def test_no_hardcoded_aws_access_key(self, ci_workflow_content):
        """CI pipeline must not contain aws-access-key-id as a direct value."""
        # Should not set aws-access-key-id to a literal key (only via OIDC)
        assert not re.search(r"aws-access-key-id:\s*AKIA[0-9A-Z]{16}", ci_workflow_content), (
            "CI pipeline must not contain hardcoded AWS access key IDs"
        )

    def test_uses_oidc_configure_credentials(self, ci_workflow_content):
        """CI pipeline must use aws-actions/configure-aws-credentials for OIDC."""
        assert "aws-actions/configure-aws-credentials" in ci_workflow_content, (
            "CI pipeline must use aws-actions/configure-aws-credentials for OIDC-based AWS auth"
        )

    def test_no_aws_secret_access_key_in_pipeline(self, ci_workflow_content):
        """CI pipeline must not set aws-secret-access-key directly."""
        # Ensure no literal secret key is set (OIDC should be used instead)
        lines_with_secret = [
            line for line in ci_workflow_content.splitlines()
            if "aws-secret-access-key" in line.lower()
            and not line.strip().startswith("#")
        ]
        assert len(lines_with_secret) == 0, (
            "CI pipeline must not set aws-secret-access-key — use OIDC instead of long-lived credentials"
        )

    def test_push_to_ecr_requires_scan_success(self, ci_workflow_yaml):
        """Push-to-ECR job must depend on both Trivy and Snyk scan jobs."""
        jobs = ci_workflow_yaml.get("jobs", {})
        push_job = jobs.get("push-to-ecr", {})
        needs = push_job.get("needs", [])
        if isinstance(needs, str):
            needs = [needs]
        assert "trivy-scan" in needs, (
            "push-to-ecr job must list 'trivy-scan' in its needs (cannot push before scan passes)"
        )
        assert "snyk-scan" in needs, (
            "push-to-ecr job must list 'snyk-scan' in its needs (cannot push before scan passes)"
        )

    def test_sarif_uploaded_to_security_tab(self, ci_workflow_content):
        """CI pipeline must upload SARIF results to GitHub Security tab."""
        assert "upload-sarif" in ci_workflow_content, (
            "CI pipeline must upload SARIF scan results to GitHub Security tab"
        )

    def test_deploy_job_runs_on_main_only(self, ci_workflow_yaml):
        """Deploy job must be conditional on the main branch."""
        jobs = ci_workflow_yaml.get("jobs", {})
        deploy_job = jobs.get("deploy", {})
        condition = deploy_job.get("if", "")
        assert "main" in condition, (
            "Deploy job must have an 'if' condition restricting deployment to the main branch"
        )
