# Benchmark mapping

Control topics map to the named benchmark. Numeric ids differ between benchmark versions, so the reports cite the topic and a reference id from the versions below. Tell the reader to confirm against the version their organisation audits.

Versions referenced: CIS AWS Foundations Benchmark v3.0, CIS Kubernetes Benchmark v1.9 (section 5 policies), Kubernetes Pod Security Standards (Baseline and Restricted profiles), CIS Docker Benchmark v1.6 (section 4 images).

| Topic key | Reference |
|---|---|
| cis-aws:network-admin-ports | CIS AWS section 5: no ingress from 0.0.0.0/0 to remote administration ports |
| cis-aws:sg-ingress | CIS AWS section 5: security group ingress restrictions |
| cis-aws:iam-no-full-admin | CIS AWS section 1: no policy with full administrative privileges (Action and Resource both wildcard) |
| cis-aws:iam-least-privilege | CIS AWS section 1: least-privilege IAM policies |
| cis-aws:s3-no-public | CIS AWS section 2 (storage): S3 public access blocked at bucket and account level |
| cis-aws:ebs-encryption | CIS AWS section 2 (storage): EBS encryption |
| cis-aws:rds-encryption | CIS AWS section 2 (storage): RDS encryption at rest |
| cis-aws:rds-no-public | CIS AWS section 2 (storage): RDS not publicly accessible |
| cis-aws:imdsv2 | CIS AWS section 5: EC2 metadata service allows only IMDSv2 |
| cis-aws:no-hardcoded-creds | Secure-by-default practice (AWS Well-Architected SEC02); no CIS id |
| pss:baseline-privileged | Pod Security Standards Baseline: Privileged Containers |
| pss:baseline-host-namespaces | Pod Security Standards Baseline: Host Namespaces |
| pss:baseline-capabilities | Pod Security Standards Baseline: Capabilities |
| pss:baseline-hostpath | Pod Security Standards Baseline: HostPath Volumes |
| pss:restricted-escalation | Pod Security Standards Restricted: Privilege Escalation |
| pss:restricted-nonroot | Pod Security Standards Restricted: Running as Non-root |
| cis-k8s:no-privileged | CIS Kubernetes 5.2: minimize admission of privileged containers |
| cis-k8s:no-escalation | CIS Kubernetes 5.2: minimize allowPrivilegeEscalation |
| cis-k8s:no-host-namespaces | CIS Kubernetes 5.2: minimize host PID, IPC, network |
| cis-k8s:no-root | CIS Kubernetes 5.2: minimize root containers |
| cis-k8s:drop-capabilities | CIS Kubernetes 5.2: minimize added capabilities |
| cis-k8s:readonly-rootfs | Hardening practice (NSA/CISA Kubernetes Hardening Guide): immutable filesystem |
| cis-k8s:image-pinning | Hardening practice: pinned image tags or digests |
| cis-k8s:rbac-no-wildcards | CIS Kubernetes 5.1: minimize wildcard use in Roles and ClusterRoles |
| cis-k8s:rbac-cluster-admin | CIS Kubernetes 5.1: cluster-admin role used only where required |
| cis-docker:4.1-user | CIS Docker 4.1: create a user for the container |
| cis-docker:4.2-trusted-base | CIS Docker 4.2: use trusted base images |
| cis-docker:4.6-healthcheck | CIS Docker 4.6: add HEALTHCHECK |
| cis-docker:no-sshd | CIS Docker: do not run sshd in containers |
| cis-docker:4.9-copy-not-add | CIS Docker 4.9: use COPY instead of ADD |
| cis-docker:4.10-no-secrets | CIS Docker 4.10: do not store secrets in Dockerfiles |
