# Cloud Security Incident Response Runbook

**Environment:** AWS (single account, single region)
**Primary scenario:** S3 bucket data exposure
**Secondary scenario:** Security group open to the internet (SSH/RDP)
**Framework:** NIST SP 800-61 (Detection & Analysis → Containment, Eradication & Recovery → Post-Incident Activity)

---

## 1. Scope and Automation Coverage

| Scenario | Trigger (CloudTrail management event) | Alert | Automated playbook |
|---|---|---|---|
| S3 bucket made public | `PutBucketPolicy`, `PutBucketAcl`, `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock` | `AlertFunction` → SNS | `S3PlaybookFunction` |
| Security group open to `0.0.0.0/0` or `::/0` on sensitive ports | `AuthorizeSecurityGroupIngress` | `AlertFunction` → SNS | `SecurityGroupPlaybookFunction` |

Event flow: `API call → CloudTrail → EventBridge rule → Lambda → SNS email`.
Each event is sent to both the alert Lambda and the matching playbook, so the responder receives an alert and a remediation result (or a failure notice) for every incident.

**Limits of the automation**
- Rules only fire in the region where the stack is deployed.
- Playbooks act on configuration. They do not determine whether data was accessed or who else holds access.
- Bucket-level and security group API calls are logged as management events. Object-level reads (`GetObject`) are only logged if CloudTrail data events or S3 server access logging were enabled **before** the incident.

---

## 2. Deployment

```bash
aws cloudformation deploy \
  --template-file template.yaml \
  --stack-name ir-runbook-lab \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides AlertEmail=you@example.com VpcId=vpc-xxxxxxxx
```

Confirm the SNS subscription from the email AWS sends, otherwise no alerts are delivered.

```bash
aws cloudformation describe-stacks --stack-name ir-runbook-lab \
  --query "Stacks[0].Outputs" --output table
```

---

## 3. Incident A: S3 Bucket Data Exposure

### 3.1 Detection
- **Automated:** email `[Security Alert] PutBucketPolicy on <bucket>` containing actor ARN, source IP, event name and event ID.
- **Other sources:** AWS Config / Security Hub finding, report from a third party.
- **Severity:** treat as **High** if the bucket holds anything other than public website content. Treat as **Critical** if it holds customer or regulated data.

### 3.2 Analysis
Goal: establish what was exposed, for how long, and who did it.

1. Confirm the current state.
   ```bash
   aws s3api get-public-access-block --bucket <bucket>
   aws s3api get-bucket-policy-status --bucket <bucket>
   aws s3api get-bucket-policy --bucket <bucket>
   aws s3api get-bucket-acl --bucket <bucket>
   ```
2. Build the timeline from CloudTrail.
   ```bash
   aws cloudtrail lookup-events \
     --lookup-attributes AttributeKey=ResourceName,AttributeValue=<bucket> \
     --query "Events[].[EventTime,EventName,Username]" --output table
   ```
   The first change that made the bucket public marks the **start of exposure**. The playbook's own `PutBucketPublicAccessBlock` (or the manual fix) marks the **end**.
3. Identify the actor from the alert (`actor`, `sourceIP`). Determine if the change was an authorised mistake or a malicious/compromised-credential action (unfamiliar IP, unusual time, role never used for S3 changes).
4. Classify the data: `aws s3 ls s3://<bucket> --recursive --summarize`, then check with the data owner.
5. Determine access during the exposure window using S3 server access logs or CloudTrail data events, filtering out requests with no authenticated principal. If neither was enabled, assume all objects were accessed.

### 3.3 Containment
- **Automated:** `S3PlaybookFunction` enables all four Block Public Access settings. This overrides any public policy or ACL immediately.
- **Verify:** an SNS email `[Security] S3 REMEDIATED: <bucket>` arrives and `get-public-access-block` shows all four settings `true`.
- If the actor is suspected to be compromised, also contain the identity (section 6.3).
- If no remediation email arrives or a `FAILED` email arrives, go to section 6.1.

### 3.4 Eradication
- **Automated:** the playbook deletes a public bucket policy and resets a public ACL to `private`. The deleted policy is included in the SNS message for the record.
- **Manual:**
  - Search for other public paths: other buckets changed by the same actor (`lookup-events` by `Username`), pre-signed URLs issued by the exposed principal, and replication or cross-account grants.
  - If credentials were compromised, rotate them (section 6.3).
  - Remove or rotate any secrets found in the exposed objects.

### 3.5 Recovery
1. Obtain approval from the data owner before restoring any access.
2. If the business needs the previously public content, publish it through CloudFront with Origin Access Control instead of a public bucket. Do not disable Block Public Access.
3. Validate that the bucket is private:
   ```bash
   curl -I https://<bucket>.s3.amazonaws.com/<object-key>   # expect 403
   aws s3api get-public-access-block --bucket <bucket>
   ```
4. Return the bucket to normal operation and close the alert.

### 3.6 Post-Incident Activity
- Write the incident report: timeline, root cause, data affected, exposure window, actions taken, time to detect and time to contain.
- Notify legal/privacy if personal or regulated data was accessible externally (breach-notification deadlines may apply).
- Corrective actions: enable account-level Block Public Access, enable data events or access logging on sensitive buckets, restrict `s3:PutBucketPolicy`/`s3:PutBucketAcl` via IAM or SCP.
- Update this runbook with anything that was missing or wrong.

---

## 4. Incident B: Security Group Open to the Internet

| Phase | Actions |
|---|---|
| **Detection** | Alert `[Security Alert] AuthorizeSecurityGroupIngress on sg-xxxx`. |
| **Analysis** | `aws ec2 describe-security-groups --group-ids <sg>` to see the rule. `aws ec2 describe-network-interfaces --filters Name=group-id,Values=<sg>` to list attached resources. CloudTrail `lookup-events` for the actor and time. Check VPC Flow Logs, auth logs on the instances for connections from unknown IPs during the open period. |
| **Containment** | **Automated:** `SecurityGroupPlaybookFunction` revokes the `0.0.0.0/0` / `::/0` source for ports in `SensitivePorts` (default 22, 3389) or any all-traffic rule. Confirm via the `[Security] SG REMEDIATED` email. |
| **Eradication** | If flow logs or host logs show unknown logins: isolate the instance (section 6.2 step 4), rotate keys and credentials on it, and investigate for persistence (new users, cron jobs, authorized_keys). |
| **Recovery** | Replace the rule with a specific source CIDR or use SSM Session Manager and remove inbound admin ports entirely. Verify with `describe-security-groups`. Restore the instance from a clean image if compromise is confirmed. |
| **Post-incident** | Record root cause, adopt preventive controls (IAM restrictions on `ec2:AuthorizeSecurityGroupIngress`, Config rule `restricted-ssh`). |

---

## 5. Notification Reference

| Email subject | Meaning | Responder action |
|---|---|---|
| `[Security Alert] <API> on <resource>` | Suspicious call observed | Start analysis |
| `[Security] S3 REMEDIATED: <bucket>` | Playbook succeeded | Verify, continue with analysis/eradication |
| `[Security] SG REMEDIATED: <sg>` | Playbook succeeded | Verify, continue with analysis |
| `[Security] S3 remediation FAILED: <bucket>` | Playbook error | Section 6.1 immediately |
| `[Security] SG remediation FAILED: <sg>` | Playbook error | Section 6.2 immediately |
| Alert email, no remediation email within 2 minutes | Playbook did not run or the rule did not match | Section 6.1 / 6.2 |

---

## 6. Manual Intervention Guidelines

Use these when a playbook fails, does not run, or when the incident extends beyond what it fixes.

### 6.1 S3 playbook failed, did not run, or is insufficient

1. **Read the failure.** The `FAILED` email contains the error. Common causes:
   - `AccessDenied`: a bucket policy or SCP denies the Lambda role, or the bucket is in another account.
   - Bucket in another region: events are not routed to the stack's region.
   - Lambda timeout or throttling: check CloudWatch Logs group `/aws/lambda/<S3PlaybookFunction>`.
2. **Contain manually** (requires `s3:PutBucketPublicAccessBlock`):
   ```bash
   aws s3api put-public-access-block --bucket <bucket> \
     --public-access-block-configuration \
     BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
   ```
3. **If you lack permission**, escalate to an administrator or the security team lead. Do not wait: if the console is available, set Block Public Access there.
4. **Save the evidence before changing anything else:**
   ```bash
   aws s3api get-bucket-policy --bucket <bucket> > policy-backup.json
   aws s3api get-bucket-acl --bucket <bucket> > acl-backup.json
   ```
5. **Eradicate:**
   ```bash
   aws s3api delete-bucket-policy --bucket <bucket>
   aws s3api put-bucket-acl --bucket <bucket> --acl private
   ```
   If the bucket policy also grants legitimate access to other principals, edit it to remove only the public statement instead of deleting it.
6. **If data was accessed by unknown parties** (section 3.2 step 5): escalate to the incident commander and privacy/legal, and treat exposed secrets as compromised.
7. **Fix the pipeline.** Open a ticket to resolve the cause of the playbook failure and verify the fix by running the test in section 7.

### 6.2 Security group playbook failed, did not run, or is insufficient

1. Read the `FAILED` email and the Lambda logs. Typical causes: missing `ec2:RevokeSecurityGroupIngress`, the rule was already removed, or the group is in another region.
2. Locate the offending rule:
   ```bash
   aws ec2 describe-security-group-rules --filters Name=group-id,Values=<sg> \
     --query "SecurityGroupRules[?IsEgress==\`false\`]"
   ```
3. Revoke it:
   ```bash
   aws ec2 revoke-security-group-rules --group-id <sg> --security-group-rule-ids <sgr-id>
   ```
4. **If an instance may be compromised:** create a dedicated empty security group (no inbound or outbound rules) and attach it to the instance in place of its current groups. Snapshot the volumes before any shutdown to preserve evidence.
   ```bash
   aws ec2 modify-instance-attribute --instance-id <i-id> --groups <isolation-sg>
   ```
5. If the rule was needed for a legitimate task, replace it with a specific CIDR or SSM Session Manager access.

### 6.3 Credential compromise suspected (actor unknown or unauthorised)

1. Identify the principal from the alert (`actor`).
2. **IAM user:** deactivate keys and remove console access.
   ```bash
   aws iam update-access-key --user-name <user> --access-key-id <key-id> --status Inactive
   aws iam delete-login-profile --user-name <user>
   ```
3. **IAM role / temporary credentials:** invalidate existing sessions by attaching an inline policy that denies all actions for tokens issued before the current time.
   ```bash
   aws iam put-role-policy --role-name <role> --policy-name RevokeOldSessions \
     --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"<current-UTC-time>"}}}]}'
   ```
4. Review all actions by the principal for the last 90 days with CloudTrail `lookup-events --lookup-attributes AttributeKey=Username,AttributeValue=<name>`. Look for new users, access keys, roles, bucket policy changes and logging being disabled.
5. Issue new credentials only after the root cause is understood.

### 6.4 Escalation

| Condition | Escalate to |
|---|---|
| Sensitive or regulated data was accessible externally | Incident commander, privacy/legal |
| Malicious actor suspected | Security team lead |
| Playbook cannot be fixed within the working session | Platform/cloud engineering owner |

---

## 7. Testing the Playbooks

**S3 playbook**
```bash
BUCKET=$(aws cloudformation describe-stacks --stack-name ir-runbook-lab \
  --query "Stacks[0].Outputs[?OutputKey=='BucketName'].OutputValue" --output text)

aws s3api put-bucket-policy --bucket $BUCKET --policy '{
  "Version":"2012-10-17",
  "Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject",
  "Resource":"arn:aws:s3:::'$BUCKET'/*"}]}'
```
Expected within ~1–2 minutes: alert email, `S3 REMEDIATED` email, and `get-public-access-block` showing all four settings `true`.

**Security group playbook**
```bash
SG=$(aws cloudformation describe-stacks --stack-name ir-runbook-lab \
  --query "Stacks[0].Outputs[?OutputKey=='SecurityGroupId'].OutputValue" --output text)

aws ec2 authorize-security-group-ingress --group-id $SG \
  --protocol tcp --port 22 --cidr 0.0.0.0/0
```
Expected: alert email, `SG REMEDIATED` email, and no `0.0.0.0/0` rule left on the group.

**Failure path (to exercise section 6):** temporarily remove `s3:PutBucketPublicAccessBlock` from `S3PlaybookRole`, repeat the S3 test and confirm the `FAILED` email, then follow section 6.1 and restore the permission.

**Cleanup**
```bash
aws s3 rm s3://$BUCKET --recursive
aws cloudformation delete-stack --stack-name ir-runbook-lab
```

---

## 8. Maintenance

- Review after every incident and at least every six months.
- Re-run section 7 after any change to the template, IAM or SCPs.
- Keep `SensitivePorts` and the EventBridge event lists aligned with the organisation's security policy.
