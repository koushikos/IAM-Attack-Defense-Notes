# 🛡️ IAM Attack Defense Notes
## Cloud Identity and Access Management Security - From Both Sides

---

> *"Understanding how attackers view IAM misconfigurations is the first step toward building robust defenses."*

This repository serves as a comprehensive guide for security professionals, cloud engineers, and anyone responsible for securing identity and access management in cloud environments. It covers IAM from both an attacker's perspective (for awareness) and a defender's perspective (for protection).

**Purpose:** Educational only. Understanding attack vectors helps organizations build stronger defenses.

---

## 📑 Table of Contents

1. [Introduction to IAM](#1-introduction-to-iam)
2. [Common IAM Misconfigurations](#2-common-iam-misconfigurations)
3. [Privilege Escalation Concepts](#3-privilege-escalation-concepts)
4. [IAM Hardening Checklist](#4-iam-hardening-checklist)
5. [Real IAM Breach Examples](#5-real-iam-breach-examples)
6. [Monitoring & Detection Strategies](#6-monitoring--detection-strategies)
7. [Interview Relevance](#7-interview-relevance)

---

## 1. Introduction to IAM

### What is Identity and Access Management (IAM)?

Identity and Access Management (IAM) is a framework of policies, processes, and technologies that ensures the right individuals have access to the right resources at the right times. In cloud environments, IAM serves as the foundational security layer controlling who can access what resources and what actions they can perform.

IAM encompasses several critical components:
- **Identities**: Users, applications, services, and machines that require access
- **Credentials**: Passwords, API keys, tokens, and certificates used to verify identity
- **Permissions**: Rules that define what actions an identity can perform
- **Policies**: Structured documents that grant or deny access to resources

### Authentication vs Authorization

Understanding the distinction between authentication and authorization is fundamental to IAM security:

**Authentication (AuthN)**
- The process of verifying the identity of a principal (user, service, or application)
- Answers the question: "Who are you?"
- Methods include: passwords, multi-factor authentication (MFA), biometrics, certificates, and tokens
- Example: Entering your password and MFA code to log into AWS

**Authorization (AuthZ)**
- The process of determining what an authenticated identity can access
- Answers the question: "What can you do?"
- Implemented through policies, roles, and permission boundaries
- Example: An IAM user with read-only access to S3 buckets

**Key Insight:** Authentication must precede authorization. A system must first verify identity before evaluating permissions.

### IAM in AWS, Azure, and GCP

Each major cloud provider implements IAM differently but with similar core concepts:

#### AWS IAM

| Component | Description |
|-----------|-------------|
| **IAM Users** | Long-term credentials for individual users |
| **IAM Groups** | Collections of users with shared permissions |
| **IAM Roles** | Temporary credentials for workloads or cross-account access |
| **Policies** | JSON documents defining permissions (AWS Managed, Customer Managed, Inline) |
| **Permission Boundaries** | Limits maximum permissions for an entity |
| **Service Control Policies (SCPs)** | Organization-level permission restrictions |

**Key Services:** AWS IAM, AWS STS (Security Token Service), IAM Identity Center (formerly SSO)

#### Azure AD (Entra ID)

| Component | Description |
|-----------|-------------|
| **Users** | Identities for individuals, can be cloud-only or synchronized |
| **Groups** | Collection of users or service principals |
| **Service Principals** | Application identities for services |
| **Managed Identities** | Automatically managed credentials for Azure resources |
| **Role Assignments** | RBAC permissions at subscription, resource group, or resource level |
| **Conditional Access** | Policy-based access controls with conditions |

**Key Services:** Microsoft Entra ID, Azure RBAC, Azure AD Privileged Identity Management (PIM)

#### GCP IAM

| Component | Description |
|-----------|-------------|
| **Principals** | Users, service accounts, groups, or domains |
| **Roles** | Collections of permissions (Primitive, Predefined, Custom) |
| **Service Accounts** | Identities for workloads and applications |
| **Policies** | Bindings between principals and roles |
| **Organization Policies** | Organization-wide constraints |
| **Workload Identity** | Secure access to GCP from external environments |

**Key Services:** Cloud IAM, Identity-Aware Proxy (IAP), BeyondCorp

### Cross-Cloud Considerations

Modern organizations often use multi-cloud environments. Key cross-cloud IAM concepts include:
- **Federation**: Using external identity providers (IdP) like Okta, Ping Identity
- **SAML/OIDC**: Standard protocols for identity federation
- **Just-in-Time (JIT) Access**: Temporary elevation of privileges
- **Zero Trust**: Never trust, always verify - regardless of network location

---

## 2. Common IAM Misconfigurations

IAM misconfigurations represent one of the leading causes of cloud security breaches. Understanding these vulnerabilities helps organizations prioritize remediation efforts.

### 2.1 Wildcard Policies

**What It Is:**
Using asterisk (*) in IAM policies that grant overly broad permissions, such as:
```
json
{
  "Effect": "Allow",
  "Action": "*",
  "Resource": "*"
}
```

**Risk and Impact:**
- **Principle of Least Privilege Violation**: Grants unnecessary permissions
- **Lateral Movement**: Attackers with compromised credentials can access multiple services
- **Data Exfiltration**: Full access to S3, databases, or storage services
- **Cryptocurrency Mining**: Attackers can deploy mining containers using compute resources
- **Account Takeover**: Complete control over the cloud environment

**Real-World Example:** The Capital One breach (2019) exploited a misconfigured web application firewall that allowed lateral movement to IAM roles with excessive permissions.

### 2.2 Overprivileged Roles

**What It Is:**
IAM roles or service accounts with more permissions than required for their function. Often occurs when:
- Developers attach administrator policies for convenience
- Built-in administrator roles are used for daily tasks
- Service accounts accumulate permissions over time without review

**Risk and Impact:**
- **Privilege Escalation**: Attackers can leverage overprivileged accounts to gain higher permissions
- **Blast Radius Expansion**: Compromised accounts affect more resources
- **Compliance Violations**: Fails audits for separation of duties
- **Insider Threats**: Malicious employees have broader access

**Best Practice:** Implement permission boundaries and regularly review role assignments using tools like AWS IAM Access Analyzer or Azure AD access reviews.

### 2.3 No Multi-Factor Authentication (MFA)

**What It Is:**
User accounts, especially privileged ones, configured without MFA enforcement.

**Risk and Impact:**
- **Credential Stuffing Attacks**: Stolen passwords from other breaches can be reused
- **Phishing Success**: Without MFA, compromised passwords grant immediate access
- **Brute Force Attacks**: Easier to compromise single-factor accounts
- **Account Takeover**: Privileged account compromise without second factor

**Statistics:**
- 81% of data breaches involve compromised credentials
- MFA can prevent 99.9% of account compromise attacks (Microsoft)

**Enforcement Strategies:**
- Enable MFA for all users, especially administrators
- Use hardware security keys (FIDO2) for privileged accounts
- Implement Conditional Access policies requiring MFA

### 2.4 Hardcoded Credentials

**What It Is:**
Embedding API keys, passwords, secrets, or access tokens directly in source code, configuration files, or environment variables.

**Common Locations:**
- Source code repositories (GitHub, GitLab)
- Configuration files (config.json, .env files)
- Container images
- Serverless function code
- CI/CD pipeline configurations

**Risk and Impact:**
- **Secret Sprawl**: Secrets spread across multiple locations are hard to rotate
- **Supply Chain Attacks**: Compromised secrets in dependencies affect multiple organizations
- **Continuous Access**: Unlike temporary credentials, leaked access keys remain valid until rotated
- **Lateral Movement**: API keys often have broader permissions than intended

**Real-World Example:** Several high-profile breaches have occurred due to AWS access keys committed to public GitHub repositories. Attackers actively scan for such keys using automated tools.

**Prevention:**
- Use secrets management services (AWS Secrets Manager, Azure Key Vault, GCP Secret Manager)
- Implement automated secret scanning in CI/CD pipelines
- Rotate credentials regularly
- Never store secrets in source code

---

## 3. Privilege Escalation Concepts

Privilege escalation in cloud IAM occurs when an identity obtains higher-level permissions than originally assigned. Understanding these patterns helps security teams detect and prevent unauthorized access expansion.

### 3.1 PassRole Abuse

**Concept:**
The `PassRole` permission allows an identity to attach an IAM role to a resource (such as an EC2 instance or Lambda function). If an attacker can pass a role with elevated permissions to a resource they control, they can assume that role's permissions.

**Detection:**
- Monitor for `iam:PassRole` API calls with unusual role combinations
- Alert on roles with administrative privileges being passed to new resources
- Review trust policies for unnecessary `PassRole` permissions

**Prevention:**
- Implement permission boundaries that restrict which roles can be passed
- Use service-specific IAM roles instead of passing roles manually
- Apply least privilege to `PassRole` permissions specifically
- Enable AWS IAM Access Analyzer to identify risky PassRole configurations

### 3.2 Policy Attachment Misuse

**Concept:**
In AWS, policies can be attached to users, groups, or roles. Misconfigurations occur when:
- Policies with overly broad permissions are attached to resources
- Inline policies bypass policy evaluation controls
- Customer-managed policies are modified to grant additional permissions

**Detection:**
- Monitor AWS CloudTrail for `PutUserPolicy`, `PutGroupPolicy`, `PutRolePolicy` events
- Alert on new policy attachments to identities
- Review policy changes against known-good baselines

**Prevention:**
- Use customer-managed policies instead of inline policies for auditability
- Implement approval workflows for policy changes
- Use IAM Access Analyzer to identify overly permissive policies
- Enable AWS Config rules to detect policy modifications

### 3.3 Trust Policy Misconfigurations

**Concept:**
Trust policies define which principals can assume a role. Misconfigurations include:
- External principal access (e.g., allowing all AWS accounts)
- Wildcard in principal field
- Missing conditions on cross-account access
- Overly permissive account access

**Example of Risky Trust Policy:**
```
json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": "*",
    "Action": "sts:AssumeRole"
  }]
}
```

**Detection:**
- Review all trust policies for overly broad principal definitions
- Monitor for new role creations with permissive trust policies
- Alert on cross-account access to sensitive roles

**Prevention:**
- Always specify exact account IDs or IAM principals in trust policies
- Use conditions to restrict assumed role access (e.g., IP address, MFA)
- Regularly audit trust relationships using IAM Access Analyzer
- Implement AWS Organizations service control policies (SCPs) to restrict trust policy modifications

---

## 4. IAM Hardening Checklist

Use this checklist to validate your IAM security posture:

### Authentication Security
- [ ] Enforce MFA for all users, especially administrators
- [ ] Use hardware MFA (FIDO2/U2F) for privileged accounts
- [ ] Implement password policies (minimum length, complexity, expiration)
- [ ] Disable root account access keys; use root for emergencies only
- [ ] Enable Azure AD Conditional Access policies requiring MFA

### Authorization Security
- [ ] Implement least privilege permissions for all identities
- [ ] Remove unused IAM users, roles, and access keys
- [ ] Use permission boundaries to limit maximum permissions
- [ ] Avoid wildcard (*) in Action and Resource fields
- [ ] Use AWS IAM Access Analyzer to identify public and cross-account access
- [ ] Review and audit IAM policies quarterly

### Credential Management
- [ ] Rotate access keys and passwords regularly (90 days or less)
- [ ] Use temporary credentials (STS) instead of long-lived keys
- [ ] Store secrets in secrets management services (not in code)
- [ ] Implement automated secret scanning in CI/CD pipelines
- [ ] Enable credential reports for compliance monitoring

### Monitoring and Governance
- [ ] Enable CloudTrail in all regions
- [ ] Implement centralized log aggregation
- [ ] Set up alerts for IAM changes (CreateUser, CreateRole, AttachRolePolicy)
- [ ] Use AWS GuardDuty for threat detection
- [ ] Conduct regular access reviews (quarterly for privileged, semi-annual for others)
- [ ] Implement AWS Config rules for continuous compliance

### Network and Access Control
- [ ] Use VPC endpoints for AWS service access
- [ ] Implement security groups with least privilege rules
- [ ] Use private subnets for sensitive workloads
- [ ] Enable AWS PrivateLink for service access
- [ ] Implement VPN or Direct Connect for administrative access

### Organization-Level Controls
- [ ] Use AWS Organizations or Azure Management Groups
- [ ] Implement Service Control Policies (SCPs) or Azure policies
- [ ] Enable AWS IAM Identity Center for centralized access
- [ ] Use separate AWS accounts for different environments (prod, dev, audit)
- [ ] Implement preventive controls at organization level

---

## 5. Real IAM Breach Examples

### Case Study 1: Capital One Data Breach (2019)

**Overview:**
Capital One suffered a data breach exposing personal information of over 100 million customers. The breach was traced to a misconfigured web application firewall (WAF) in their AWS environment.

**IAM-Related Vulnerabilities:**
1. **Overprivileged IAM Role**: The compromised WAF had an IAM role with excessive permissions that allowed access to S3 buckets
2. **Missing Network Restrictions**: The IAM role could be assumed from anywhere, not just from within the VPC
3. **Lack of Least Privilege**: The role had administrative-like permissions beyond what the WAF required

**Root Cause Analysis:**
The attacker exploited a server-side request forgery (SSRF) vulnerability in the WAF, which allowed them to retrieve temporary credentials from the instance metadata service. The IAM role attached to the instance had broad permissions to access S3 buckets containing customer data.

**Defense Lessons:**
- Implement instance metadata service v2 (IMDSv2) with token-based access
- Apply least privilege to IAM roles attached to compute resources
- Use security groups to restrict metadata service access
- Implement network segmentation to limit blast radius
- Enable CloudTrail logging for all API activity

### Case Study 2: GitHub Secrets Exposure (2020-2023)

**Overview:**
Multiple organizations experienced data breaches due to AWS access keys and secrets accidentally committed to public GitHub repositories.

**IAM-Related Vulnerabilities:**
1. **Hardcoded Credentials**: AWS access keys embedded in source code
2. **Overprivileged Service Accounts**: Keys with administrative permissions
3. **No Secret Rotation**: Exposed keys remained valid for extended periods

**Root Cause Analysis:**
Developers frequently embedded AWS credentials in code examples, CI/CD configurations, or infrastructure-as-code templates. Automated scanners by attackers continuously monitor public repositories for exposed secrets.

**Defense Lessons:**
- Never store credentials in source code
- Use secrets management services for all sensitive data
- Implement pre-commit hooks to scan for secrets
- Enable GitHub secret scanning alerts
- Rotate credentials immediately upon exposure detection
- Use short-lived credentials via AWS STS for CI/CD

### Case Study 3: SolarWinds Supply Chain Attack (2020)

**Overview:**
The SolarWinds breach affected thousands of organizations worldwide through a compromised software update mechanism. While primarily a supply chain attack, IAM misconfigurations amplified the impact.

**IAM-Related Vulnerabilities:**
1. **Overprivileged Service Accounts**: Applications running with excessive permissions
2. **Lack of Credential Segmentation**: Production credentials used across environments
3. **Missing MFA**: Administrative accounts without multi-factor authentication

**Root Cause Analysis:**
Attackers compromised SolarWinds' build system and injected malicious code into the Orion update. When organizations deployed the update, the malicious code executed with the permissions of the SolarWinds service account, which in many cases had Domain Admin privileges in Active Directory.

**Defense Lessons:**
- Implement strict least privilege for service accounts
- Use separate credentials for different environments
- Enforce MFA for all administrative access
- Monitor for unusual application behavior
- Implement application-layer firewalls and EDR solutions
- Conduct regular security assessments

---

## 6. Monitoring & Detection Strategies

Effective IAM security requires continuous monitoring and proactive detection of misconfigurations and suspicious activities.

### Cloud-Native Monitoring Services

**AWS:**
- **AWS CloudTrail**: Logs all API activity across AWS services
- **Amazon GuardDuty**: Threat detection using machine learning
- **AWS Config**: Tracks resource configuration changes
- **AWS IAM Access Analyzer**: Identifies resource access outside your account
- **AWS Security Hub**: Centralized security findings aggregation

**Azure:**
- **Microsoft Sentinel**: Cloud-native SIEM with advanced threat detection
- **Azure AD Sign-in Logs**: Authentication and authorization events
- **Azure Monitor**: Comprehensive monitoring and alerting
- **Microsoft Defender for Cloud**: Cloud security posture management

**GCP:**
- **Cloud Audit Logs**: Tracks API calls and administrative actions
- **Security Command Center**: Centralized security and risk management
- **Chronicle**: Google's SIEM for threat detection
- **Binary Authorization**: Ensures only trusted containers are deployed

### Key Detection Rules

**Authentication Anomalies:**
- Failed login attempts from unusual locations
- Login from unfamiliar devices
- Multiple simultaneous sessions
- Login outside business hours

**Authorization Anomalies:**
- New policy attachments to users or roles
- Creation of new IAM users or roles
- Changes to trust policies
- Unusual service usage patterns

**Privilege Escalation Indicators:**
- `iam:PassRole` to privileged roles
- `sts:AssumeRole` from unexpected sources
- Addition of permissions to existing policies
- Creation of new administrator accounts

### Recommended Alert Configurations

| Alert Type | Trigger | Severity |
|------------|---------|----------|
| New IAM User Created | `CreateUser` API | High |
| MFA Disabled | `DeactivateMFADevice` | Critical |
| Policy Modified | `PutUserPolicy`, `PutRolePolicy` | High |
| New Role Assumed | `AssumeRole` outside business hours | Medium |
| Credential Usage Spike | Unusual API call volume | Medium |
| Cross-Account Access | Access from unexpected account IDs | High |

### Log Analysis Best Practices

1. **Centralize All Logs**: Aggregate CloudTrail, Azure AD logs, and GCP Cloud Audit Logs into a SIEM
2. **Retain Logs Sufficiently**: Minimum 90 days for investigation, longer for compliance
3. **Implement Real-Time Alerting**: Use rules to detect threats as they occur
4. **Establish Baselines**: Understand normal behavior to detect anomalies
5. **Conduct Regular Reviews**: Weekly or monthly review of security findings
6. **Automate Response**: Use SOAR or cloud-native automation for common incidents

---

## 7. Interview Relevance

Understanding IAM security is essential for cloud security roles. Here are common interview topics and questions:

### Common Interview Questions

**Fundamentals:**
1. Explain the difference between authentication and authorization
2. What is the principle of least privilege?
3. How does IAM differ across AWS, Azure, and GCP?

**Architecture:**
4. Design a secure IAM strategy for a multi-account AWS environment
5. How would you implement federated access between on-premises AD and AWS?
6. What is the purpose of service control policies (SCPs)?

**Security:**
7. How would you detect and respond to privilege escalation attempts?
8. What steps would you take to secure a service account with admin privileges?
9. How do you implement just-in-time (JIT) access for administrators?

**Monitoring:**
10. What CloudTrail events would you monitor for IAM security?
11. How would you detect if an access key was leaked?
12. What metrics would you track for IAM security posture?

### Scenario-Based Questions

**Scenario 1:** "You discover an IAM user with administrator access has been inactive for 6 months. What do you do?"

**Expected Answer:** Immediately disable the account, rotate all credentials, review CloudTrail for any usage, investigate why monitoring didn't detect the inactivity, implement automatic credential rotation, and establish access review processes.

**Scenario 2:** "An employee reports they received an MFA prompt they didn't request. What are your next steps?"

**Expected Answer:** Assume compromise, disable user's MFA, force password reset, review sign-in logs for unauthorized access, check for rule changes in email, and document the incident.

**Scenario 3:** "Your security team discovers a repository with exposed AWS access keys. What actions do you take?"

**Expected Answer:** Immediately rotate the exposed keys, assess what resources the keys had access to, review CloudTrail for any misuse, scan other repositories for similar issues, implement secret scanning, and investigate how keys were exposed.

### Technical Skills to Demonstrate

- Writing IAM policies (JSON/YAML)
- Configuring cross-account access
- Implementing identity federation (SAML, OIDC)
- Using CLI tools for IAM management
- Reading and analyzing CloudTrail logs
- Configuring Azure RBAC roles
- Implementing GCP Workload Identity

### Certifications That Validate IAM Knowledge

| Certification | Provider | Focus |
|---------------|----------|-------|
| AWS Security Specialty | AWS | Advanced IAM, incident response |
| AWS Solutions Architect Associate | AWS | IAM best practices, architecture |
| Microsoft Security Operations Analyst | Microsoft | Azure AD, Sentinel |
| Google Cloud Security Engineer | Google | GCP IAM, Security Command Center |
| CCSP | (ISC)² | Cloud security fundamentals |

---

## 🔐 Conclusion

IAM security is the foundation of cloud security. By understanding common misconfigurations, attack patterns, and defense strategies, security professionals can significantly reduce their organization's attack surface.

**Key Takeaways:**
1. Implement least privilege at all times
2. Enforce MFA for all users, especially administrators
3. Monitor continuously and respond to alerts promptly
4. Conduct regular access reviews and credential rotations
5. Use cloud-native security tools to automate detection

**Remember:** Security is a continuous process, not a destination. Stay informed, stay vigilant, and keep learning.

---

## 📚 Additional Resources

- [AWS IAM Documentation](https://docs.aws.amazon.com/iam/)
- [Azure AD Documentation](https://learn.microsoft.com/azure/active-directory/)
- [GCP IAM Documentation](https://cloud.google.com/iam/docs)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
- [Cloud Security Alliance (CSA)](https://cloudsecurityalliance.org)
- [NIST SP 800-53 Access Control](https://csrc.nist.gov/publications/sp800-53)

---

## 🤝 Contributing

Contributions are welcome! Please submit a pull request or open an issue to suggest improvements or additional case studies.

---

## ⚠️ Disclaimer

This content is for educational purposes only. The techniques described should only be used in authorized security assessments with proper permission. Always follow ethical security practices and comply with applicable laws and regulations.

---

## 📄 License

This project is licensed under the MIT License.

---

*Last Updated: February 2026*
*Author: Cloud Security Community*
