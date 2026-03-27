# DevSecOps Kubernetes Container Security POC

A production-grade proof-of-concept demonstrating end-to-end DevSecOps practices for containerised workloads on AWS EKS. This project integrates automated vulnerability scanning, Kubernetes security hardening, least-privilege IAM controls, and a fully automated CI/CD pipeline — aligning with the security-first engineering culture expected of a Senior DevOps Engineer.

---

## Overview

This POC addresses the full container security lifecycle:

- **Build-time security** — multi-stage Docker builds that eliminate build tooling from production images, pin base image digests, and enforce non-root execution
- **Scan-time security** — Trivy and Snyk integrated into GitHub Actions; CRITICAL-severity findings block the pipeline before any image is pushed
- **Deploy-time security** — Kubernetes Pod Security Contexts, NetworkPolicies, and RBAC enforce least-privilege at runtime
- **Infrastructure security** — Terraform provisions EKS, ECR (with native scan-on-push), IRSA roles, and KMS-encrypted secrets — no long-lived AWS credentials anywhere in the pipeline

The application under demonstration is a lightweight Python REST API, but the patterns here apply to any containerised microservice.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        GitHub Actions CI/CD                      │
│                                                                  │
│  Push / PR  ──►  Build Image  ──►  Trivy Scan  ──►  Snyk Scan   │
│                                         │              │         │
│                                    CRITICAL?       CRITICAL?     │
│                                         │              │         │
│                                    FAIL ◄──────────────┘         │
│                                         │                        │
│                                    PASS ──►  Push to ECR         │
│                                                   │              │
│                                              Helm Deploy         │
│                                           (rolling update)       │
└───────────────────────────────┬─────────────────────────────────┘
                                │  OIDC (no long-lived keys)
                                ▼
┌───────────────────────────────────────────────────────────────────┐
│                           AWS Account                             │
│                                                                   │
│   ┌──────────────┐    ┌─────────────────────────────────────┐    │
│   │  ECR Registry│    │           EKS Cluster               │    │
│   │  scan-on-push│    │                                     │    │
│   │  KMS encrypt │    │  ┌──────────────────────────────┐   │    │
│   └──────────────┘    │  │  Namespace: devsecops-app    │   │    │
│                        │  │                              │   │    │
│   ┌──────────────┐    │  │  Deployment (non-root,       │   │    │
│   │  IAM / IRSA  │◄───┼──│  readOnly FS, no privesc)    │   │    │
│   │  Least-priv  │    │  │                              │   │    │
│   └──────────────┘    │  │  NetworkPolicy (deny-all +   │   │    │
│                        │  │  explicit allow rules)       │   │    │
│   ┌──────────────┐    │  │                              │   │    │
│   │  KMS Key     │    │  │  RBAC (Role + RoleBinding)   │   │    │
│   │  Secrets enc │    │  └──────────────────────────────┘   │    │
│   └──────────────┘    └─────────────────────────────────────┘    │
└───────────────────────────────────────────────────────────────────┘
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| Container runtime | Docker (multi-stage, non-root) |
| Image scanning | Trivy, Snyk |
| Orchestration | Kubernetes 1.28 (AWS EKS) |
| Package management | Helm 3 |
| CI/CD | GitHub Actions |
| Infrastructure as Code | Terraform 1.7 |
| Cloud | AWS (EKS, ECR, IAM, KMS, Secrets Manager) |
| Language | Python 3.11 (FastAPI) |
| Testing | pytest |
| Auth | OIDC (GitHub Actions → AWS, no long-lived keys) |

---

## Repository Structure

```
devsecops-k8s-container-security-poc/
├── README.md
├── .github/
│   └── workflows/
│       └── devsecops-pipeline.yml   # Full CI/CD + security scanning pipeline
├── docker/
│   └── Dockerfile                   # Multi-stage, hardened production image
├── kubernetes/
│   ├── deployment.yaml              # Deployment with full Pod Security Context
│   ├── network-policy.yaml          # Default-deny + explicit allow NetworkPolicy
│   └── rbac.yaml                    # ServiceAccount, Role, RoleBinding (IRSA)
├── terraform/
│   └── main.tf                      # EKS, ECR, IRSA, KMS infrastructure
└── tests/
    └── test_security_controls.py    # 30+ automated security config tests
```

---

## Key Security Controls

### 1. Multi-Stage Docker Build
- **Builder stage** installs all build dependencies (pip, compilers) but is discarded
- **Production stage** copies only the compiled application — no pip, no shell tools, no package managers in the final image
- Base image pinned to a specific SHA256 digest to prevent supply-chain drift
- Non-root user (`appuser`, UID 1000) created and enforced at image build time
- No `SUID`/`SGID` binaries; minimal OS package footprint

### 2. Trivy Container Scanning
- Scans both OS packages and Python dependencies for CVEs
- `--exit-code 1` on CRITICAL severity — pipeline fails immediately, image never reaches ECR
- SARIF output uploaded to GitHub Security tab for visibility
- Runs on every push and pull request — no bypass possible

### 3. Snyk Scanning
- Secondary scan for application-layer dependency vulnerabilities
- Snyk token stored as a GitHub Actions secret, never in code
- Results surfaced in Snyk dashboard and GitHub PR checks

### 4. Kubernetes Pod Security Context
- `runAsNonRoot: true` — Kubernetes enforces non-root even if Dockerfile is misconfigured
- `readOnlyRootFilesystem: true` — prevents runtime writes to container filesystem
- `allowPrivilegeEscalation: false` — blocks `setuid`/`setgid` escalation
- `seccompProfile: RuntimeDefault` — syscall filtering via seccomp
- `capabilities: drop: ["ALL"]` — removes all Linux capabilities from the container

### 5. NetworkPolicy (Default-Deny)
- Default deny-all ingress and egress applied to the namespace
- Explicit allow rules for:
  - Ingress from the `ingress-nginx` namespace only
  - Egress to `kube-dns` on port 53 (UDP/TCP) for DNS resolution
  - Egress to AWS endpoints on HTTPS (443) for SDK calls
- No pod-to-pod lateral movement without an explicit policy

### 6. RBAC — Least Privilege
- Dedicated `ServiceAccount` per application — no default SA
- `Role` grants only the specific verbs (`get`, `list`) on the specific resources (`configmaps`, `secrets`) the application actually needs
- No `ClusterRole` — namespace-scoped only
- `RoleBinding` ties the role to the service account exclusively

### 7. IRSA — No Long-Lived AWS Credentials
- IAM Role for Service Accounts (IRSA) uses OIDC federation
- The Kubernetes service account is annotated with the IAM role ARN
- AWS SDK in the pod automatically assumes the role via the projected token — no `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` environment variables anywhere
- IAM role trust policy restricts assumption to the exact namespace/service-account combination

### 8. ECR Security
- `scan_on_push = true` — every pushed image is scanned by AWS Inspector
- `image_tag_mutability = IMMUTABLE` — tags cannot be overwritten; guarantees deployment reproducibility
- KMS customer-managed key encrypts all images at rest
- Repository policy restricts pull access to the IRSA role only

### 9. CI/CD OIDC Authentication
- GitHub Actions uses OIDC to obtain short-lived AWS credentials per job
- No IAM user, no stored access keys — credentials expire when the job finishes
- AWS IAM trust policy restricts token acceptance to the specific GitHub org/repo/branch

---

## How to Run

### Prerequisites

- AWS CLI configured with admin credentials (for initial Terraform apply only)
- Terraform >= 1.7
- kubectl >= 1.28
- Helm >= 3.12
- Docker >= 24
- Python >= 3.11 (for running tests)

### 1. Provision Infrastructure

```bash
cd terraform
terraform init
terraform plan -var="cluster_name=devsecops-poc" -var="aws_region=eu-west-2"
terraform apply -auto-approve
```

This creates:
- EKS cluster with managed node group
- ECR repository with scan-on-push and KMS encryption
- IRSA role with least-privilege ECR pull policy
- KMS key for Kubernetes secrets encryption

### 2. Configure kubectl

```bash
aws eks update-kubeconfig --region eu-west-2 --name devsecops-poc
```

### 3. Build and Scan Locally (Optional)

```bash
cd docker
docker build -t devsecops-poc:local .

# Run Trivy locally
trivy image --severity CRITICAL,HIGH devsecops-poc:local

# Run Snyk locally (requires Snyk CLI + auth)
snyk container test devsecops-poc:local
```

### 4. Run Security Config Tests

```bash
pip install pytest pyyaml
cd tests
pytest test_security_controls.py -v
```

Expected output: 30+ tests passing, validating Dockerfile, Kubernetes manifests, Terraform config, and CI pipeline.

### 5. Deploy via CI/CD

Push to the `main` branch. The GitHub Actions pipeline will:
1. Build the Docker image
2. Run Trivy scan — fails on CRITICAL CVEs
3. Run Snyk scan
4. Push image to ECR (tagged with Git SHA)
5. Deploy to EKS via Helm with a rolling update strategy

Monitor the deployment:

```bash
kubectl rollout status deployment/devsecops-app -n devsecops-app
kubectl get pods -n devsecops-app
```

### 6. Verify Security Controls at Runtime

```bash
# Confirm pod runs as non-root
kubectl exec -n devsecops-app deploy/devsecops-app -- id

# Confirm read-only filesystem (write attempt should fail)
kubectl exec -n devsecops-app deploy/devsecops-app -- touch /test-write

# Check network policy is enforced
kubectl get networkpolicy -n devsecops-app

# Check RBAC
kubectl get rolebinding -n devsecops-app -o yaml
```

---

## Security Decisions Log

| Decision | Rationale |
|---|---|
| Trivy over Clair | Trivy integrates natively with GitHub Actions, supports SBOM output, and covers both OS and language packages in one tool |
| IRSA over kube2iam | IRSA is the AWS-native solution; no additional DaemonSet required; enforced at the EKS control plane level |
| readOnlyRootFilesystem | Eliminates an entire class of runtime attacks (dropper malware cannot write to disk) |
| Immutable ECR tags | Prevents tag mutation attacks; every deployment is fully reproducible from Git SHA |
| KMS for secrets | Satisfies compliance requirements (PCI-DSS, SOC2) for encryption at rest with customer-managed keys |
| OIDC for CI | Eliminates the most common source of AWS credential leakage in CI/CD pipelines |

---

## Author

Mourya Padmanabhuni — Senior DevOps Engineer
GitHub: [mouryapt](https://github.com/mouryapt)
LinkedIn: [mourya-padmanabhuni](https://www.linkedin.com/in/mourya-padmanabhuni/)
